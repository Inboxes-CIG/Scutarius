#!/usr/bin/env python3
"""Privileged helper for the scutarius web GUI.

Only this fixed, root-owned script may run as root (sudoers). Every action
and every argument is validated here - the web process is never trusted.

Output is JSON for everything except the read-only text actions
(nft / wg-show / ipsec-status / logs).
"""

from __future__ import annotations

import base64
import copy
import fcntl
import grp
import hashlib
import hmac
import io
import ipaddress
import json
import os
import pwd
import re
import shlex
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import acme as acmemod  # noqa: E402
import automation as autmod  # noqa: E402
import blocklog as blocklogmod  # noqa: E402
import config as appconfig  # noqa: E402
import cluster as clmod  # noqa: E402
import configbackup as cfgmod  # noqa: E402
import ddns as ddnsmod  # noqa: E402
import diagnostics as diagmod  # noqa: E402
import dnsfilter as dnsfmod  # noqa: E402
import installer as installermod  # noqa: E402
import kernelroutes as kernmod  # noqa: E402
import migrations as migmod  # noqa: E402
import monitoring as monmod  # noqa: E402
import multiwan as mwmod  # noqa: E402
import pbr as pbrmod  # noqa: E402
import pki as pkimod  # noqa: E402
import resolver as resolvmod  # noqa: E402  (local module next to this file)
import s2s as s2smod  # noqa: E402
import blocklists as blmod  # noqa: E402  (local module next to this file)
import geoip as geomod  # noqa: E402  (local module next to this file)
import interfaces as ifaces  # noqa: E402  (local module next to this file)
import leases as leasemod  # noqa: E402  (local module next to this file)
import openconnect as ocmod  # noqa: E402  (local module next to this file)
import openvpn as ovpnmod  # noqa: E402
import openconnect_hashes as ochash  # noqa: E402
import qos  # noqa: E402
import routing  # noqa: E402
import rules  # noqa: E402  (local module next to this file)
import sshconfig as sshmod  # noqa: E402
import suricata as surmod  # noqa: E402
import sysinfo  # noqa: E402
import systemconf  # noqa: E402  (local module next to this file)
import osupdate as osumod  # noqa: E402
import updater as updatermod  # noqa: E402  (local module next to this file)
import vpnlog as vpnlogmod  # noqa: E402  (local module next to this file)
import wireguard as wgmod  # noqa: E402

STATE = Path(os.environ.get("SCUTARIUS_STATE_DIR", "/etc/scutarius"))
CONFIG_FILE = STATE / "config.json"
NFT_CONF = Path("/etc/nftables.conf")
WG_DIR = Path("/etc/wireguard")
WG_CONF = WG_DIR / "wg0.conf"
WG_KEY = WG_DIR / "server.key"
# AppArmor confines /usr/bin/wg to @{etc_rw}/wireguard/{,**}; a runtime config
# below /run (or /root) is rejected with "fopen: Permission denied".
WG_FAST = Path("/etc/wireguard/.scutarius-wg0.conf")
SWANCTL_DIR = Path("/etc/swanctl/conf.d")
SURICATA_EVE = Path("/var/log/suricata/eve.json")
SURICATA_RULES = Path("/var/lib/suricata/rules/suricata.rules")
SURICATA_FILE = STATE / "suricata.json"
SURICATA_YAML = Path(surmod.SURICATA_YAML)
SURICATA_CUSTOM_RULES = Path(surmod.CUSTOM_RULES_FILE)
SURICATA_DISABLE_CONF = Path(surmod.DISABLE_CONF_FILE)
SURICATA_DROP_CONF = Path(surmod.DROP_CONF_FILE)
SURICATA_CANDIDATE_RULES = Path("/etc/suricata/rules/scutarius-candidate.rules")
SURICATA_OVERRIDE = Path(surmod.OVERRIDE_FILE)
SURICATA_UNIT = Path(surmod.SERVICE_UNIT_FILE)
SCRIPTS_FILE = STATE / "scripts.json"
NETWATCH_FILE = STATE / "netwatch.json"
CRON_FILE = Path(autmod.CRON_FILE)
SCRIPT_RUNTIME_FILE = Path(autmod.SCRIPT_RUNTIME_FILE)
SCRIPTS_LOG_FILE = Path(autmod.SCRIPTS_LOG_FILE)
NETWATCH_RUNTIME_FILE = Path(autmod.NETWATCH_RUNTIME_FILE)
NETWATCH_LOG_FILE = Path(autmod.NETWATCH_LOG_FILE)
NETWATCH_TIMER = "scutarius-netwatch.timer"
SCRIPT_PREFIX = "scutarius-script-"
DNS_FILTER_FILE = STATE / "dns-filter.json"
DNS_FILTER_CONF = Path(dnsfmod.FILTER_CONF_FILE)
DNS_FILTER_SOURCE_DIR = STATE / "dnsfilter-sources"
DNS_FILTER_JOB_FILE = Path("/run/scutarius-dnsfilter-update.json")
DNS_FILTER_JOB_LOCK = Path("/run/scutarius-dnsfilter-update.lock")
DNS_FILTER_JOB_LOG = Path("/run/scutarius-dnsfilter-update.log")
OPENVPN_FILE = STATE / ovpnmod.SETTINGS_FILE
OPENVPN_USERS_FILE = STATE / ovpnmod.USERS_FILE
OPENVPN_S2S_FILE = STATE / ovpnmod.S2S_FILE
OPENVPN_AUTH_STATE_FILE = STATE / ovpnmod.AUTH_STATE_FILE
OPENVPN_DIR = ovpnmod.DIR
OPENVPN_DAEMON = Path('/usr/sbin/openvpn')
BLOCKLISTS_FILE = STATE / "blocklists.json"
GEOIP_FILE = STATE / "geoip.json"
MONITORING_FILE = STATE / "monitoring.json"
CLUSTER_FILE = STATE / clmod.CLUSTER_FILE
CLUSTER_RUNTIME_FILE = STATE / clmod.CLUSTER_RUNTIME_FILE
CLUSTER_DIR = Path(clmod.CLUSTER_DIR)
CLUSTER_KEY = Path(clmod.CLUSTER_KEY_FILE)
CLUSTER_PUB = Path(clmod.CLUSTER_PUB_FILE)
CLUSTER_KNOWN_HOSTS = Path(clmod.CLUSTER_KNOWN_HOSTS)
CLUSTER_HISTORY_DIR = Path(clmod.CLUSTER_HISTORY_DIR)
CONNTRACKD_CONF = Path(clmod.CONNTRACKD_CONF)
CONNTRACKD_SERVICE = clmod.CONNTRACKD_SERVICE
SNMP_CONF = Path(monmod.SNMP_CONF_FILE)
SYSLOG_CONF = Path(monmod.SYSLOG_CONF_FILE)
MONITORING_LOG_FILE = Path(monmod.LOG_FILE)
MULTIWAN_FILE = STATE / "multiwan.json"
MULTIWAN_SCRIPT = Path(mwmod.SCRIPT_PATH)
MULTIWAN_UNIT = Path(mwmod.UNIT_FILE)
MULTIWAN_TIMER = Path(mwmod.TIMER_FILE)
MULTIWAN_RUNTIME_FILE = Path(mwmod.RUNTIME_FILE)
MULTIWAN_LOG_FILE = Path(mwmod.LOG_FILE)
MULTIWAN_SERVICE_TEXT = """[Unit]
Description=scutarius Multi-WAN probe run
Documentation=file:/opt/scutarius/README.md
After=network-online.target nftables.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/scutarius-root multiwan-run
TimeoutStartSec=300
Nice=5
"""
MULTIWAN_TIMER_TEXT = """[Unit]
Description=scutarius Multi-WAN periodic probe timer
Documentation=file:/opt/scutarius/README.md

[Timer]
OnBootSec=20s
OnUnitActiveSec=10s
AccuracySec=1s
Unit=scutarius-multiwan.service

[Install]
WantedBy=timers.target
"""
MULTIWAN_TIMER_NAME = "scutarius-multiwan.timer"
MULTIWAN_SERVICE_NAME = "scutarius-multiwan.service"
PKI_FILE = STATE / "pki.json"
PKI_DIR = Path(pkimod.PKI_DIR)
PKI_CA_DIR = Path(pkimod.CA_DIR)
PKI_ISSUED_DIR = Path(pkimod.ISSUED_DIR)
S2S_CONF_FILE = Path(s2smod.CONNECTIONS_CONF)
S2S_SECRETS_FILE = Path(s2smod.SECRETS_CONF)
SWANCTL_CERT_DIR = Path(s2smod.CERT_DIR)
SWANCTL_KEY_DIR = Path(s2smod.KEY_DIR)
ACME_FILE = STATE / "acme.json"
ACME_RENEW_SERVICE = Path(acmemod.RENEW_SERVICE_FILE)
ACME_RENEW_TIMER = Path(acmemod.RENEW_TIMER_FILE)
ACME_RENEW_SERVICE_TEXT = """[Unit]
Description=scutarius Let's Encrypt renewal check
Documentation=file:/opt/scutarius/README.md
After=network-online.target nftables.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/scutarius-root acme-renew
TimeoutStartSec=900
Nice=5
"""
ACME_RENEW_TIMER_TEXT = """[Unit]
Description=scutarius Let's Encrypt renewal timer
Documentation=file:/opt/scutarius/README.md

[Timer]
OnCalendar=daily
RandomizedDelaySec=12h
AccuracySec=1h
Unit=scutarius-acme-renew.service

[Install]
WantedBy=timers.target
"""
ACME_RENEW_TIMER_NAME = "scutarius-acme-renew.timer"
PBR_FILE = STATE / "pbr.json"
PBR_SCRIPT = Path(pbrmod.SCRIPT_PATH)
PBR_UNIT = Path(pbrmod.UNIT_FILE)
PBR_RUNTIME_FILE = Path(pbrmod.RUNTIME_FILE)
DDNS_FILE = STATE / "ddns.json"
KERNEL_ROUTES_FILE = STATE / "kernel-routes.json"
KERNEL_ROUTES_RUNTIME = Path("/run/scutarius-kernel-routes-state.json")
KERNEL_ROUTES_UNIT = Path("/etc/systemd/system/scutarius-kernel-routes.service")
KERNEL_ROUTES_SERVICE_NAME = "scutarius-kernel-routes.service"
KERNEL_ROUTES_SERVICE_TEXT = """[Unit]
Description=scutarius kernel static routes (main table)
Documentation=file:/opt/scutarius/README.md
After=network-online.target systemd-networkd-wait-online.service scutarius-pbr.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/scutarius-root kernel-routes-run
TimeoutStartSec=60
Nice=5

[Install]
WantedBy=multi-user.target
"""
DDNS_RUNTIME_FILE = Path("/run/scutarius-ddns-state.json")
DDNS_SERVICE = Path("/etc/systemd/system/scutarius-ddns.service")
DDNS_TIMER = Path("/etc/systemd/system/scutarius-ddns.timer")
DDNS_SERVICE_NAME = "scutarius-ddns.service"
DDNS_TIMER_NAME = "scutarius-ddns.timer"
DDNS_SERVICE_TEXT = """[Unit]
Description=scutarius Dynamic DNS updater
Documentation=file:/opt/scutarius/README.md
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/scutarius-root ddns-run
TimeoutStartSec=120
Nice=5
"""
DDNS_TIMER_TEXT = """[Unit]
Description=scutarius Dynamic DNS periodic updater

[Timer]
OnBootSec=60s
OnUnitActiveSec=300s
AccuracySec=30s
Unit=scutarius-ddns.service

[Install]
WantedBy=timers.target
"""
PBR_SERVICE_TEXT = """[Unit]
Description=scutarius Policy Routing apply
Documentation=file:/opt/scutarius/README.md
After=network-online.target nftables.service scutarius-multiwan.timer
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash -c "if [ -x /usr/local/sbin/scutarius-multiwan-apply ]; then /usr/local/sbin/scutarius-multiwan-apply; fi; exec /usr/local/sbin/scutarius-pbr-apply"
TimeoutStartSec=120
Nice=5

[Install]
WantedBy=multi-user.target
"""

INTERFACES_FILE = STATE / "interfaces.json"
APPLIED_FILE = STATE / "interfaces.applied.json"
PENDING_FILE = STATE / "pending.json"
BACKUP_ROOT = STATE / "backups"
SCHEDULE_FILE = STATE / "backup-schedule.json"
BACKUP_SERVICE_UNIT = Path("/etc/systemd/system") / cfgmod.SCHEDULE_SERVICE_NAME
BACKUP_TIMER_UNIT = Path("/etc/systemd/system") / cfgmod.SCHEDULE_TIMER_NAME
FILTER_RULES_FILE = STATE / "filter-rules.json"
FILTER_CHAINS_FILE = STATE / "filter-chains.json"
NAT_RULES_FILE = STATE / "nat-rules.json"
ADDRESS_LISTS_FILE = STATE / "address-lists.json"
OPENCONNECT_FILE = STATE / "openconnect.json"
GROUPS_FILE = STATE / "openconnect-groups.json"
LDAP_FILE = STATE / "openconnect-ldap.json"
RADIUS_FILE = STATE / "openconnect-radius.json"
TOTP_FILE = STATE / "openconnect-totp.json"
OPENCONNECT_HASH_FILE = STATE / ochash.HASH_FILE_NAME
NTP_FILE = STATE / systemconf.NTP_FILE
SSH_FILE = STATE / sshmod.STATE_FILE
SSHD_CONFIG = Path(sshmod.CONFIG_FILE)
ROUTING_FILE = STATE / "routing.json"
QOS_FILE = STATE / "qos.json"
FRR_DIR = Path("/etc/frr")
FRR_CONF = FRR_DIR / "frr.conf"
FRR_DAEMONS = FRR_DIR / "daemons"
FRR_DROPIN = Path("/etc/systemd/system/frr.service.d/10-scutarius-startlimit.conf")
FRR_DROPIN_TEXT = "[Unit]\nStartLimitIntervalSec=0\n"
QOS_SCRIPT = Path("/usr/local/sbin/scutarius-qos-apply")
QOS_UNIT = Path("/etc/systemd/system/scutarius-qos.service")
QOS_UNIT_NAME = "scutarius-qos.service"
QOS_UNIT_TEXT = """[Unit]
Description=scutarius QoS (tc egress shaping/classes and ingress rate limits)
StartLimitIntervalSec=0
Wants=network-online.target
After=network-online.target systemd-networkd-wait-online.service
ConditionPathExists=/usr/local/sbin/scutarius-qos-apply

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/scutarius-qos-apply
RemainAfterExit=yes
TimeoutStartSec=180

[Install]
WantedBy=multi-user.target
"""
CERT_STORE = STATE / "certificates"
CHRONY_SOURCES = Path(systemconf.CHRONY_SOURCES)
CHRONY_CONF = Path(systemconf.CHRONY_CONF)
CHRONY_UBUNTU_SOURCES = Path(systemconf.CHRONY_UBUNTU_SOURCES)
CHRONY_DISABLED_DIR = Path(systemconf.CHRONY_DISABLED_DIR)
OCSERV_CONF = Path(ocmod.OCSERV_CONF)
OCSERV_PASSWD = Path(ocmod.OCSERV_PASSWD)
OCSERV_SSL_DIR = Path(ocmod.OCSERV_CERT).parent
OCSERV_CERT = Path(ocmod.OCSERV_CERT)
OCSERV_KEY = Path(ocmod.OCSERV_KEY)
OCSERV_OCCTL_SOCKET = ocmod.OCSERV_OCCTL_SOCKET
OCSERV_GROUPS_DIR = Path(ocmod.OCSERV_GROUPS_DIR)
OCSERV_AUTH_JSON = Path(ocmod.OCSERV_AUTH_JSON)
PAM_OCSERV = Path(ocmod.PAM_OCSERV)
VPN_AUTH_SCRIPT = Path(ocmod.VPN_AUTH_SCRIPT)
OCSERV_DROPIN = Path("/etc/systemd/system/ocserv.service.d/10-scutarius-startlimit.conf")
VPN_AUTH_STATE_FILE = STATE / "vpn-auth-state.json"
VPN_AUTH_LOCK_FILE = Path("/run/scutarius-vpn-auth.lock")
OCSERV_DROPIN_TEXT = "[Unit]\nStartLimitIntervalSec=0\n"
EXTRAUSERS_DIR = Path("/var/lib/extrausers")
EXTRAUSERS_PASSWD = EXTRAUSERS_DIR / "passwd"
EXTRAUSERS_GROUP = EXTRAUSERS_DIR / "group"
EXTRAUSERS_LOCK = Path("/run/scutarius-extrausers.lock")
NETPLAN_DIR = Path("/etc/netplan")
DNSMASQ_CONF = Path("/etc/dnsmasq.d/scutarius.conf")
DNSMASQ_TEST = Path("/run/scutarius-dnsmasq-test.conf")
RADVD_CONF = Path("/etc/radvd.conf")
KEA_CONF = Path("/etc/kea/kea-dhcp6.conf")
NDPPD_CONF = Path("/etc/ndppd.conf")
NDPPD_UNIT = Path("/etc/systemd/system/scutarius-ndppd.service")
NDPPD_UNIT_NAME = "scutarius-ndppd.service"
NDPPD_UNIT_TEXT = """[Unit]
Description=scutarius NDP proxy daemon (Shared /64)
Wants=network-online.target
After=network-online.target systemd-networkd-wait-online.service
ConditionPathExists=/etc/ndppd.conf

[Service]
Type=simple
ExecStart=/usr/sbin/ndppd -c /etc/ndppd.conf
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
"""
NETROLLBACK = "/usr/local/sbin/scutarius-netrollback"
KEEPALIVED_DIR = Path("/etc/keepalived")
KEEPALIVED_CONF = KEEPALIVED_DIR / "keepalived.conf"
MSTP_CONF = Path("/etc/bridge-stp.conf")
L2_SCRIPT = Path("/usr/local/sbin/scutarius-l2-apply")
L2_UNIT = Path("/etc/systemd/system/scutarius-l2.service")
L2_UNIT_NAME = "scutarius-l2.service"
L2_UNIT_TEXT = """[Unit]
Description=scutarius L2 runtime settings (ethtool, ARP, bridge VLAN filtering, RSTP, VXLAN DF)
Wants=network-online.target
After=network-online.target systemd-networkd-wait-online.service
ConditionPathExists=/usr/local/sbin/scutarius-l2-apply

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/scutarius-l2-apply
RemainAfterExit=yes
TimeoutStartSec=180

[Install]
WantedBy=multi-user.target
"""

UNITS = {
    "nftables",
    "suricata",
    "strongswan",
    "wg-quick@wg0",
    "ocserv",
    "scutarius-openvpn-user",
    "scutarius-openvpn-s2s-server",
    "scutarius",
    "ssh",
    "fail2ban",
    "dnsmasq",
}
SERVICE_ACTIONS = {"start", "stop", "restart", "reload", "try-restart"}
KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")


class HelperError(RuntimeError):
    pass


# --------------------------------------------------------------------------
# utils
# --------------------------------------------------------------------------
def run(
    cmd: list[str],
    timeout: int = 60,
    check: bool = False,
    input_text: str | None = None,
) -> subprocess.CompletedProcess:
    env = dict(os.environ, PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        check=False,
        input=input_text if input_text is not None else "",
    )
    if check and proc.returncode != 0:
        raise HelperError(f"{' '.join(cmd)} fehlgeschlagen: {proc.stderr.strip() or proc.stdout.strip()}")
    return proc


def read_json(path: Path, default):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as exc:
        raise HelperError(f"{path} nicht lesbar: {exc}") from exc


def write_file(path: Path, text: str, mode: int = 0o644) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def config() -> dict:
    cfg = read_json(CONFIG_FILE, {})
    result = {
        "wan_if": cfg.get("wan_if", "wan0"),
        "lan_if": cfg.get("lan_if", "lan0"),
        "lan_net": cfg.get("lan_net", "192.168.56.0/24"),
        "lan_ip": cfg.get("lan_ip", "192.168.56.10"),
        "wg_net": cfg.get("wg_net", "10.10.0.0/24"),
        "wg_port": int(cfg.get("wg_port", 51820)),
        "wg_endpoint": cfg.get("wg_endpoint", "192.168.56.10"),
        "gui_port": int(cfg.get("gui_port", 8443) or 8443),
        "gui_access_enabled": cfg.get("gui_access_enabled", False),
        "gui_access_ips": cfg.get("gui_access_ips") or [],
    }
    try:
        wg_state = wgmod.normalize_state(
            read_json(STATE / "wireguard.json", {"peers": []}), result
        )
        result["wg_interfaces"] = [
            {
                "name": item["name"],
                "network": item["network"],
                "port": item["port"],
                "enabled": bool(item.get("enabled", True)),
            }
            for item in wg_state["interfaces"]
        ]
    except (HelperError, wgmod.WireGuardError, ValueError):
        result["wg_interfaces"] = [
            {"name": "wg0", "network": result["wg_net"], "port": result["wg_port"], "enabled": False}
        ]
    try:
        ipsec_raw = read_json(STATE / "ipsec.json", {})
        if not isinstance(ipsec_raw, dict):
            ipsec_raw = {}
        result["ipsec_configured"] = bool(
            str(ipsec_raw.get("psk") or "").strip() or ipsec_raw.get("connections")
        )
    except HelperError:
        result["ipsec_configured"] = False
    return result


def validate_wg_key(value: object, what: str) -> str:
    text = str(value or "").strip()
    if not KEY_RE.fullmatch(text):
        raise HelperError(f"Ungueltiger WireGuard-Schluessel ({what})")
    return text


def service_state(unit: str) -> str:
    proc = run(["systemctl", "is-active", unit], timeout=10)
    return (proc.stdout.strip() or "unknown")


# --------------------------------------------------------------------------
# firewall
# --------------------------------------------------------------------------
def _load_network_state() -> dict | None:
    data = read_json(INTERFACES_FILE, None)
    if not isinstance(data, dict) or not data.get("adopted"):
        return None
    try:
        inv = ifaces.inventory()
    except Exception:  # noqa: BLE001 - inventory is optional for validation fallback
        inv = None
    try:
        return ifaces.normalize_state(data, inv)
    except ifaces.InterfaceError as exc:
        raise HelperError(f"Netzwerkzustand ungueltig: {exc}") from exc


def _apply_firewall_text(text: str) -> dict:
    candidate = Path("/run/scutarius-nftables.conf")
    write_file(candidate, text, 0o600)

    check = run(["nft", "-c", "-f", str(candidate)], timeout=30)
    if check.returncode != 0:
        return {
            "ok": False,
            "error": "nft -c: " + (check.stderr.strip() or check.stdout.strip()),
        }

    backup = None
    if NFT_CONF.exists():
        backup = NFT_CONF.read_text(encoding="utf-8")

    shutil.copyfile(candidate, NFT_CONF)
    os.chmod(NFT_CONF, 0o644)
    apply = run(["nft", "-f", str(NFT_CONF)], timeout=30)
    if apply.returncode != 0:
        if backup is not None:
            write_file(NFT_CONF, backup, 0o644)
            run(["nft", "-f", str(NFT_CONF)], timeout=30)
        return {"ok": False, "error": "nft -f: " + (apply.stderr.strip() or apply.stdout.strip())}

    return {"ok": True}


def _firewall_state() -> tuple[list[dict], list[str], dict]:
    filter_rules = read_json(FILTER_RULES_FILE, [])
    chains = read_json(FILTER_CHAINS_FILE, [])
    nat_rules = read_json(NAT_RULES_FILE, {})
    if not isinstance(filter_rules, list):
        raise HelperError("filter-rules.json ist korrupt")
    if not isinstance(chains, list):
        raise HelperError("filter-chains.json ist korrupt")
    if not isinstance(nat_rules, dict):
        raise HelperError("nat-rules.json ist korrupt")
    return filter_rules, chains, nat_rules


def _load_address_lists() -> list[dict]:
    raw = read_json(ADDRESS_LISTS_FILE, {"lists": []})
    try:
        return rules.normalize_address_lists(raw)
    except rules.RuleError as exc:
        raise HelperError(f"address-lists.json ungueltig: {exc}") from exc


def _load_blocklists_state() -> dict:
    raw = read_json(BLOCKLISTS_FILE, blmod.default_state())
    try:
        return blmod.normalize_state(raw)
    except blmod.BlocklistError as exc:
        raise HelperError(f"blocklists.json ungueltig: {exc}") from exc


def _load_geoip_state() -> dict:
    raw = read_json(GEOIP_FILE, geomod.default_state())
    try:
        return geomod.normalize_state(raw)
    except geomod.GeoIpError as exc:
        raise HelperError(f"geoip.json ungueltig: {exc}") from exc


def _load_suricata_state() -> dict:
    raw = read_json(SURICATA_FILE, None)
    if raw is None:
        return surmod.default_state()
    try:
        return surmod.normalize_state(raw, _known_network_interfaces())
    except surmod.SuricataError as exc:
        raise HelperError(f"Suricata-Zustand ungueltig: {exc}") from exc


def _ipsec_policy_nets_from_state(state: dict) -> list[str]:
    return rules.ipsec_policy_nets_from_state(state)


def _ipsec_policy_conns_from_state(state: dict) -> list[dict]:
    conns: list[dict] = []
    for conn in state.get("connections") or []:
        if not isinstance(conn, dict):
            continue
        if not conn.get("enabled") or str(conn.get("mode") or "vti") != "policy":
            continue
        conns.append(
            {
                "remote_ts": list(conn.get("remote_ts") or []),
                "local_ts": list(conn.get("local_ts") or []),
            }
        )
    return conns


def _load_ocserv_state() -> dict:
    raw = read_json(OPENCONNECT_FILE, None)
    if raw is None:
        return ocmod.default_settings()
    try:
        return ocmod.normalize_settings(raw)
    except ocmod.OpenConnectError as exc:
        raise HelperError(f"OpenConnect-Zustand ungueltig: {exc}") from exc


def _load_monitoring_state() -> dict:
    raw = read_json(MONITORING_FILE, None)
    if raw is None:
        return monmod.default_state()
    try:
        return monmod.normalize_state(raw)
    except monmod.MonitoringError as exc:
        raise HelperError(f"monitoring.json ungueltig: {exc}") from exc


def apply_firewall(
    state: dict | None = None,
    suricata_mode: str | None = None,
    monitoring_state: dict | None = None,
) -> dict:
    cfg = config()
    filter_rules, chains, nat_rules = _firewall_state()

    # New firewall model exists -> ignore the legacy rule files so no hidden
    # rules are applied. The installer migrates old rules once.
    use_legacy = not (
        FILTER_RULES_FILE.exists()
        or FILTER_CHAINS_FILE.exists()
        or NAT_RULES_FILE.exists()
    )
    input_rules = read_json(STATE / "input-rules.json", []) if use_legacy else []
    forwards = read_json(STATE / "port-forwards.json", []) if use_legacy else []
    if not isinstance(input_rules, list) or not isinstance(forwards, list):
        raise HelperError("Regel-State ist korrupt")

    if state is None:
        state = _load_network_state()

    try:
        ocserv_state = _load_ocserv_state()
        groups_state = _load_groups_state(ocserv_state)
        ntp_state = _load_ntp_state()
        address_lists = _load_address_lists()
        blocklists_state = _load_blocklists_state()
        geoip_state = _load_geoip_state()
        ipsec_state = _load_ipsec_state()
        ipsec_policy_nets = _ipsec_policy_nets_from_state(ipsec_state)
        ipsec_policy_conns = _ipsec_policy_conns_from_state(ipsec_state)
        openvpn_settings = _load_openvpn_settings()
        openvpn_s2s = _load_openvpn_s2s()
        if monitoring_state is None:
            monitoring_state = _load_monitoring_state()
        mode = suricata_mode
        if mode is None:
            mode = _load_suricata_state().get("mode", "ips")
        if mode not in ("ips", "ids"):
            raise HelperError(f"Ungueltiger Suricata-Modus {mode!r}")
        text = rules.render_firewall(
            cfg,
            input_rules,
            forwards,
            state,
            filter_rules,
            chains,
            nat_rules,
            ocserv=ocserv_state,
            vpn_groups=groups_state["groups"],
            ntp=ntp_state,
            address_lists=address_lists,
            blocklists=blocklists_state,
            geoip=geoip_state,
            suricata_ips=(mode == "ips"),
            monitoring=monitoring_state,
            ipsec_policy_nets=ipsec_policy_nets,
            ipsec_policy_conns=ipsec_policy_conns,
            openvpn={"settings": openvpn_settings, "s2s": openvpn_s2s},
            cluster=_load_cluster_state(),
        )
    except (rules.RuleError, HelperError) as exc:
        return {"ok": False, "error": str(exc)}

    result = _apply_firewall_text(text)
    result["rules"] = len(filter_rules)
    result["forwards"] = len(nat_rules.get("dstnat") or [])
    return result


# --------------------------------------------------------------------------
# wireguard
# --------------------------------------------------------------------------
def _load_wireguard_state(cfg: dict | None = None) -> dict:
    cfg = cfg or config()
    raw = read_json(STATE / "wireguard.json", {"peers": []})
    try:
        return wgmod.normalize_state(raw, cfg)
    except wgmod.WireGuardError as exc:
        raise HelperError(f"wireguard.json ungueltig: {exc}") from exc


def _wg_read_interface_keypair(name: str) -> tuple[str, str]:
    key_path = WG_KEY if name == "wg0" else WG_DIR / f"{name}.key"
    if not key_path.exists() or key_path.stat().st_size <= 0:
        return "", ""
    private = validate_wg_key(key_path.read_text(encoding="utf-8").strip(), f"{name} PrivateKey")
    proc = run(["wg", "pubkey"], timeout=15, input_text=private + "\n")
    if proc.returncode != 0 or not proc.stdout.strip():
        raise HelperError(f"wg pubkey fuer {name} fehlgeschlagen: " + (proc.stderr.strip() or proc.stdout.strip()))
    return private, validate_wg_key(proc.stdout.strip(), f"{name} PublicKey")


def _wg_interface_keypair(name: str, interface: dict | None = None) -> tuple[str, str]:
    WG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    item = interface or {}
    configured_private = str(item.get("private_key") or "").strip()
    configured_public = str(item.get("public_key") or "").strip()
    if configured_public and not configured_private:
        raise HelperError(f"{name}: PrivateKey fehlt zum konfigurierten PublicKey")
    if configured_private and not configured_public:
        raise HelperError(f"{name}: PublicKey fehlt zum PrivateKey")
    key_path = WG_KEY if name == "wg0" else WG_DIR / f"{name}.key"
    if configured_private:
        private = validate_wg_key(configured_private, f"{name} PrivateKey")
    elif key_path.exists() and key_path.stat().st_size > 0:
        private = key_path.read_text(encoding="utf-8").strip()
    else:
        proc = run(["wg", "genkey"], timeout=15)
        if proc.returncode != 0 or not proc.stdout.strip():
            raise HelperError(f"wg genkey fuer {name} fehlgeschlagen: " + (proc.stderr.strip() or proc.stdout.strip()))
        private = proc.stdout.strip()
    private = validate_wg_key(private, f"{name} PrivateKey")
    key_needs_write = True
    if key_path.exists() and key_path.stat().st_size > 0:
        try:
            key_needs_write = key_path.read_text(encoding="utf-8").strip() != private
        except OSError:
            key_needs_write = True
    if key_needs_write:
        write_file(key_path, private + "\n", 0o600)
        try:
            shutil.chown(key_path, "root", "root")
        except (OSError, LookupError):
            pass
    proc = run(["wg", "pubkey"], timeout=15, input_text=private + "\n")
    if proc.returncode != 0 or not proc.stdout.strip():
        raise HelperError(f"wg pubkey fuer {name} fehlgeschlagen: " + (proc.stderr.strip() or proc.stdout.strip()))
    derived_public = validate_wg_key(proc.stdout.strip(), f"{name} PublicKey")
    if configured_public:
        public = validate_wg_key(configured_public, f"{name} PublicKey")
        if public != derived_public:
            raise HelperError(f"{name}: PublicKey passt nicht zum PrivateKey")
    else:
        public = derived_public
    pub_paths = [STATE / f"wg-{name}.pub"]
    if name == "wg0":
        pub_paths.append(STATE / "wg-server.pub")
    for pub_path in pub_paths:
        write_file(pub_path, public + "\n", 0o644)
        try:
            shutil.chown(pub_path, "scutarius", "scutarius")
        except (OSError, LookupError):
            pass
    return private, public


def wg_interface_keys(interface: str = "wg0") -> dict:
    name = str(interface or "wg0").strip().lower()
    if not wgmod.IFACE_RE.fullmatch(name):
        return {"ok": False, "error": "Ungueltiges WireGuard-Interface"}
    try:
        state = _load_wireguard_state()
        item = wgmod.find_interface(state, name)
        if item is None:
            return {"ok": False, "error": f"WireGuard-Interface {name} nicht gefunden"}
        private = str(item.get("private_key") or "").strip()
        public = str(item.get("public_key") or "").strip()
        if private and public:
            private = validate_wg_key(private, f"{name} PrivateKey")
            public = validate_wg_key(public, f"{name} PublicKey")
            proc = run(["wg", "pubkey"], timeout=15, input_text=private + "\n")
            if proc.returncode != 0 or not proc.stdout.strip():
                raise HelperError(
                    f"wg pubkey fuer {name} fehlgeschlagen: "
                    + (proc.stderr.strip() or proc.stdout.strip())
                )
            derived = validate_wg_key(proc.stdout.strip(), f"{name} PublicKey")
            if derived != public:
                raise HelperError(f"{name}: PublicKey passt nicht zum PrivateKey")
            return {"ok": True, "interface": name, "private_key": private, "public_key": public, "source": "state"}
        private, public = _wg_read_interface_keypair(name)
        return {"ok": True, "interface": name, "private_key": private, "public_key": public, "source": "file" if private else "none"}
    except (HelperError, OSError, wgmod.WireGuardError) as exc:
        return {"ok": False, "error": str(exc)}


def apply_wireguard() -> dict:
    cfg = config()
    state = _load_wireguard_state(cfg)
    interfaces = state["interfaces"]
    peers = state["peers"]
    configured_names = {item["name"] for item in interfaces}
    existing_confs = sorted(WG_DIR.glob("wg*.conf")) if WG_DIR.is_dir() else []
    existing_fast = sorted(WG_DIR.glob(".scutarius-wg*.conf")) if WG_DIR.is_dir() else []
    snapshot_paths: list[Path] = []
    for item in interfaces:
        name = item["name"]
        snapshot_paths += [WG_DIR / f"{name}.conf", WG_DIR / f".scutarius-{name}.conf"]
    snapshot_paths += existing_confs + existing_fast
    for pattern in ("wg*.key", "wg-*.pub", "wg-server.pub"):
        parent = STATE if pattern.startswith("wg-") else WG_DIR
        if parent.is_dir():
            snapshot_paths += sorted(parent.glob(pattern))
    snap = _snapshot_paths(sorted(set(snapshot_paths)))

    def rollback() -> None:
        _restore_paths(snap)

    active: list[dict] = []
    try:
        for item in interfaces:
            name = item["name"]
            conf_path = WG_DIR / f"{name}.conf"
            fast_path = WG_DIR / f".scutarius-{name}.conf"
            unit = f"wg-quick@{name}"
            if not item.get("enabled"):
                run(["systemctl", "disable", "--now", unit], timeout=40)
                conf_path.unlink(missing_ok=True)
                fast_path.unlink(missing_ok=True)
                continue
            old_has_mtu = False
            try:
                if conf_path.exists():
                    old_has_mtu = wgmod.parse_conf_mtu(
                        conf_path.read_text(encoding="utf-8", errors="replace")
                    ) is not None
            except OSError:
                old_has_mtu = False
            private, _public = _wg_interface_keypair(name, item)
            rendered = wgmod.render_interface_conf(item, peers, private)
            write_file(conf_path, rendered["conf"], 0o600)
            write_file(fast_path, rendered["fast"], 0o600)
            try:
                shutil.chown(conf_path, "root", "root")
                shutil.chown(fast_path, "root", "root")
            except (OSError, LookupError):
                pass
            enable_proc = run(["systemctl", "enable", unit], timeout=30)
            if enable_proc.returncode != 0:
                raise HelperError(f"{unit} nicht aktivierbar: " + (enable_proc.stderr.strip() or enable_proc.stdout.strip())[:300])
            running = run(["wg", "show", name], timeout=10).returncode == 0
            # Clearing a previously configured MTU needs a wg-quick restart so
            # the kernel interface returns to wg-quick's automatic default MTU.
            force_restart = running and item.get("mtu") is None and old_has_mtu
            if running and not force_restart:
                apply_proc = run(["wg", "syncconf", name, str(fast_path)], timeout=30)
            else:
                run(["systemctl", "reset-failed", unit], timeout=10)
                apply_proc = run(["systemctl", "restart", unit], timeout=60)
                if apply_proc.returncode == 0 and not _wait_unit(unit, 15):
                    apply_proc = subprocess.CompletedProcess(apply_proc.args, 1, "", f"{unit} nicht aktiv")
            if apply_proc.returncode != 0:
                raise HelperError(
                    f"{name}: " + ((apply_proc.stderr or "") + (apply_proc.stdout or "")).strip()[-800:]
                )
            if item.get("mtu") is not None:
                mtu_value = int(item["mtu"])
                mtu_proc = run(
                    ["ip", "link", "set", "dev", name, "mtu", str(mtu_value)],
                    timeout=15,
                )
                if mtu_proc.returncode != 0:
                    raise HelperError(
                        f"{name}: MTU {mtu_value} konnte nicht gesetzt werden: "
                        + (mtu_proc.stderr.strip() or mtu_proc.stdout.strip())[:500]
                    )
            active.append(
                {
                    "name": name,
                    "peers": rendered["peers"],
                    "port": item["port"],
                    "mtu": item.get("mtu"),
                }
            )
        for conf in existing_confs:
            match = re.fullmatch(r"(wg[0-9]{1,3})\.conf", conf.name)
            if not match or match.group(1) in configured_names:
                continue
            stale = match.group(1)
            run(["systemctl", "disable", "--now", f"wg-quick@{stale}"], timeout=40)
            for path in (
                WG_DIR / f"{stale}.conf",
                WG_DIR / f".scutarius-{stale}.conf",
                WG_DIR / f"{stale}.key",
                STATE / f"wg-{stale}.pub",
            ):
                path.unlink(missing_ok=True)
        home_result = _sync_suricata_home_net()
        if not home_result.get("ok"):
            raise HelperError(
                "Suricata HOME_NET: "
                + str(home_result.get("error") or "unbekannter Fehler")
            )
    except (HelperError, OSError, wgmod.WireGuardError) as exc:
        rollback()
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "interfaces": len(active),
        "peers": len(peers),
        "summary": wgmod.summary(state),
        "active": active,
    }


VPN_LOG_FILE = STATE / vpnlogmod.STATE_FILE
VPN_LOG_TEXT_FILE = Path("/var/log/scutarius/vpn.log")
VPN_LOG_LOCK = Path("/run/scutarius-vpnlog.lock")


@contextmanager
def _vpn_log_lock():
    fd = -1
    try:
        VPN_LOG_LOCK.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(VPN_LOG_LOCK), os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
    except OSError:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        yield
        return
    try:
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass


def _load_vpn_log() -> dict:
    try:
        raw = read_json(VPN_LOG_FILE, None)
        return vpnlogmod.normalize_state(raw)
    except Exception:  # noqa: BLE001 - log is best effort
        return vpnlogmod.default_state()


def _save_vpn_log(state: dict) -> None:
    write_file(
        VPN_LOG_FILE,
        json.dumps(state, indent=2, ensure_ascii=False) + "\n",
        0o644,
    )
    _chown_scutarius(VPN_LOG_FILE)


def _append_vpn_log_text(events: list[dict]) -> None:
    if not events:
        return
    text = "".join(vpnlogmod.format_event_line(event) + "\n" for event in events)
    try:
        VPN_LOG_TEXT_FILE.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(
            str(VPN_LOG_TEXT_FILE),
            os.O_WRONLY | os.O_CREAT | os.O_APPEND,
            0o640,
        )
        try:
            os.write(fd, text.encode("utf-8"))
        finally:
            os.close(fd)
        try:
            shutil.chown(VPN_LOG_TEXT_FILE, "scutarius", "adm")
        except (OSError, LookupError):
            pass
    except OSError:
        pass


def _persist_vpn_log(state: dict, changed: bool, emitted: list[dict]) -> None:
    if changed:
        _save_vpn_log(state)
    if emitted:
        _append_vpn_log_text(emitted)


def _wg_state_for_log() -> dict:
    try:
        cfg = config()
        raw = read_json(STATE / "wireguard.json", {"peers": []})
        return wgmod.normalize_state(raw, cfg)
    except Exception:  # noqa: BLE001
        return {"interfaces": [], "peers": []}


def _wg_samples_from_dump(interface: str, dump: str, state: dict | None = None) -> list[dict]:
    if state is None:
        state = _wg_state_for_log()
    peer_by_key = {}
    for peer in state.get("peers") or []:
        key = (str(peer.get("interface") or "wg0"), str(peer.get("pubkey") or ""))
        peer_by_key[key] = peer
    name = str(interface or "wg0").strip().lower()
    samples: list[dict] = []
    for line in str(dump or "").splitlines()[1:]:
        fields = line.split("\t")
        if len(fields) < 8:
            continue
        pubkey = fields[0]
        peer = peer_by_key.get((name, pubkey), {})
        allowed = [item.strip() for item in fields[3].split(",") if item.strip()]
        vpn_ip = str(peer.get("address") or (allowed[0] if allowed else ""))
        handshake_raw = fields[4]
        try:
            handshake = int(handshake_raw)
        except (TypeError, ValueError):
            handshake = 0
        samples.append(
            {
                "interface": name,
                "pubkey": pubkey,
                "peer": peer.get("name") or pubkey[:16],
                "peer_id": peer.get("id", ""),
                "vpn_ip": vpn_ip,
                "endpoint": fields[2] if fields[2] != "(none)" else "",
                "handshake": handshake,
            }
        )
    return samples


def _wg_peer_samples(only_interface: str = "") -> list[dict]:
    state = _wg_state_for_log()
    if only_interface:
        names = [str(only_interface).strip().lower()]
    else:
        names = [str(item.get("name") or "").lower() for item in state.get("interfaces") or [] if item.get("name")]
        if not names:
            names = ["wg0"]
    samples: list[dict] = []
    for name in names:
        if not name or not wgmod.IFACE_RE.fullmatch(name):
            continue
        proc = run(["wg", "show", name, "dump"], timeout=10)
        if proc.returncode != 0:
            continue
        samples.extend(_wg_samples_from_dump(name, proc.stdout, state))
    return samples


def _ocserv_log_samples() -> tuple[bool, bool, list[dict]]:
    """Return (running, available, sessions) for the VPN session log."""
    if service_state("ocserv") != "active":
        return False, False, []
    proc = run(
        ["occtl", "-s", OCSERV_OCCTL_SOCKET, "--json", "show", "users"],
        timeout=10,
    )
    if proc.returncode != 0:
        return True, False, []
    try:
        data = json.loads(proc.stdout or "[]")
    except ValueError:
        return True, False, []
    if isinstance(data, dict):
        data = data.get("users") or data.get("Users") or []
    labels: dict[str, str] = {}
    try:
        raw_settings = read_json(OPENCONNECT_FILE, None)
        settings = (
            ocmod.normalize_settings(raw_settings)
            if raw_settings is not None
            else ocmod.default_settings()
        )
        groups_state = _load_groups_state(settings)
        labels = {
            ocmod.group_unix_name(g["id"]): g["label"] for g in groups_state["groups"]
        }
    except Exception:  # noqa: BLE001
        labels = {}
    sessions: list[dict] = []
    for entry in data if isinstance(data, list) else []:
        if not isinstance(entry, dict):
            continue
        group_raw = str(entry.get("Groupname", "") or "")
        try:
            raw_since = int(entry.get("raw_connected_at") or 0)
        except (TypeError, ValueError):
            raw_since = 0
        sessions.append(
            {
                "id": entry.get("ID", ""),
                "user": entry.get("Username", ""),
                "group": group_raw,
                "group_label": labels.get(group_raw, group_raw),
                "remote_ip": entry.get("Remote IP", ""),
                "vpn_ip": entry.get("IPv4", ""),
                "device": entry.get("Device", ""),
                "raw_connected_at": raw_since,
            }
        )
    return True, True, sessions


def _openvpn_status_rows_for_log(
    socket_path: Path,
) -> tuple[bool, bool, list[dict]]:
    if not socket_path.exists():
        return True, False, []
    try:
        text = _openvpn_mgmt(socket_path, "status 3", timeout=4.0, expect_end=True)
    except HelperError:
        return True, False, []
    if "ERROR:" in text and "CLIENT_LIST" not in text:
        return True, False, []
    if "END" not in text and "CLIENT_LIST" not in text:
        return True, False, []
    return True, True, _parse_openvpn_status(text)


def _openvpn_user_log_samples(now: int) -> tuple[bool, bool, list[dict]]:
    if service_state("scutarius-openvpn-user.service") != "active":
        return False, False, []
    running, available, rows = _openvpn_status_rows_for_log(ovpnmod.USER_SOCKET)
    samples: list[dict] = []
    for row in rows:
        username = str(row.get("username") or "").strip()
        if not username:
            continue
        client_id = str(row.get("id") or "").strip()
        remote_ip = str(row.get("remote_ip") or "").strip()
        since = int(row.get("connected_ts") or 0)
        samples.append(
            {
                "key": f"{client_id or username}|{since}|{username}|{remote_ip}",
                "since": since,
                "fields": {
                    "user": username,
                    "session_id": client_id,
                    "remote_ip": remote_ip,
                    "vpn_ip": str(row.get("vpn_ip") or "").strip(),
                    "vpn_ip6": str(row.get("vpn_ip6") or "").strip(),
                },
            }
        )
    return running, available, samples


def _openvpn_s2s_peer_names() -> dict[str, str]:
    try:
        s2s = _load_openvpn_s2s()
        return {
            str(peer.get("id") or ""): str(peer.get("name") or "")
            for peer in s2s.get("peers") or []
            if peer.get("id")
        }
    except Exception:  # noqa: BLE001
        return {}


def _openvpn_s2s_log_samples(now: int) -> tuple[bool, bool, list[dict]]:
    if service_state("scutarius-openvpn-s2s-server.service") != "active":
        return False, False, []
    running, available, rows = _openvpn_status_rows_for_log(ovpnmod.S2S_SOCKET)
    peer_names = _openvpn_s2s_peer_names()
    samples: list[dict] = []
    for row in rows:
        peer_id = str(row.get("username") or "").strip()
        if not peer_id:
            continue
        client_id = str(row.get("id") or "").strip()
        remote_ip = str(row.get("remote_ip") or "").strip()
        since = int(row.get("connected_ts") or 0)
        samples.append(
            {
                "key": f"{client_id}|{since}|{peer_id}|{remote_ip}",
                "since": since,
                "fields": {
                    "peer": peer_names.get(peer_id) or peer_id,
                    "peer_id": peer_id,
                    "session_id": client_id,
                    "remote_ip": remote_ip,
                    "vpn_ip": str(row.get("vpn_ip") or "").strip(),
                    "vpn_ip6": str(row.get("vpn_ip6") or "").strip(),
                },
            }
        )
    return running, available, samples


def _openvpn_client_log_samples(
    state: dict, now: int
) -> tuple[list[dict], set[str], set[str]]:
    try:
        s2s = _load_openvpn_s2s()
        clients = {
            str(client.get("id") or ""): client
            for client in s2s.get("clients") or []
            if client.get("id")
        }
    except Exception:  # noqa: BLE001
        clients = {}
    samples: list[dict] = []
    stop_keys: set[str] = set()
    unavailable_keys: set[str] = set()
    section = state.get("openvpn_client") if isinstance(state.get("openvpn_client"), dict) else {}
    by_client: dict[str, list[str]] = {}
    for key in (section.get("active") or {}):
        cid = str(key).split("|", 1)[0]
        by_client.setdefault(cid, []).append(str(key))
    for cid in sorted(set(clients) | set(by_client)):
        client = clients.get(cid)
        active_keys = by_client.get(cid, [])
        if client is None or not client.get("enabled", True):
            stop_keys.update(active_keys)
            continue
        unit = f"scutarius-openvpn-client@{cid}.service"
        if service_state(unit) != "active":
            stop_keys.update(active_keys)
            continue
        try:
            socket_path = ovpnmod.client_socket_path(cid)
        except ovpnmod.OpenVpnError:
            stop_keys.update(active_keys)
            continue
        if not socket_path.exists():
            unavailable_keys.update(active_keys)
            continue
        try:
            text = _openvpn_mgmt(socket_path, "state", timeout=4.0, expect_end=True)
        except HelperError:
            unavailable_keys.update(active_keys)
            continue
        parsed = ovpnmod.parse_management_state(text)
        if parsed is None:
            unavailable_keys.update(active_keys)
            continue
        if not parsed.get("connected"):
            continue
        since = int(parsed.get("time") or 0) or now
        samples.append(
            {
                "key": f"{cid}|{since}",
                "since": since,
                "fields": {
                    "peer": str(client.get("name") or cid),
                    "peer_id": cid,
                    "interface": ovpnmod.client_interface_name(client),
                    "vpn_ip": str(parsed.get("local_ip") or ""),
                    "vpn_ip6": str(parsed.get("local_ip6") or ""),
                    "remote_ip": str(parsed.get("remote_ip") or ""),
                    "endpoint": (
                        f"{client.get('remote_host', '')}:{client.get('remote_port', '')}"
                    ),
                },
            }
        )
    return samples, stop_keys, unavailable_keys


def _ipsec_log_samples(now: int) -> tuple[bool, bool, list[dict]]:
    try:
        data = read_json(STATE / "ipsec.json", {})
    except HelperError:
        return True, False, []
    if not _ipsec_configured_data(data):
        return False, False, []
    if service_state("strongswan") != "active":
        return False, False, []
    proc = run(["swanctl", "--list-sas"], timeout=20)
    if proc.returncode != 0:
        return True, False, []
    parsed = s2smod.parse_swanctl_sas(proc.stdout, now=now)
    by_name: dict[str, dict] = {}
    for ike in parsed.get("ikes") or []:
        name = str(ike.get("name") or "").strip()
        if name and name not in by_name:
            by_name[name] = ike
    children: dict[str, list[dict]] = {}
    for sa in parsed.get("sas") or []:
        if str(sa.get("state") or "").upper() == "INSTALLED":
            children.setdefault(str(sa.get("connection") or ""), []).append(sa)
    samples: list[dict] = []
    for name, ike in by_name.items():
        since = int(ike.get("established_at") or 0) or now
        fields = {
            "connection": name,
            "peer": str(ike.get("remote_id") or ike.get("remote_ip") or ""),
            "remote_ip": str(ike.get("remote_ip") or ""),
            "local_ip": str(ike.get("local_ip") or ""),
            "session_id": str(ike.get("uniqueid") or ""),
        }
        child = (children.get(name) or [None])[0]
        if child:
            if child.get("local_ts"):
                fields["local_ts"] = ", ".join(child["local_ts"])
            if child.get("remote_ts"):
                fields["remote_ts"] = ", ".join(child["remote_ts"])
        samples.append({"key": name, "since": since, "fields": fields})
    return True, True, samples


def _vpn_log_collect_all(state: dict, emitted: list[dict], now: int) -> bool:
    changed = False
    try:
        wg_samples = _wg_peer_samples()
    except Exception:  # noqa: BLE001
        wg_samples = []
    changed = (
        vpnlogmod.record_wireguard_snapshot(
            state, wg_samples, now=now, emitted=emitted
        )
        or changed
    )
    try:
        running, available, sessions = _ocserv_log_samples()
    except Exception:  # noqa: BLE001
        running, available, sessions = True, False, []
    changed = (
        vpnlogmod.record_openconnect_snapshot(
            state,
            sessions,
            now=now,
            running=running,
            available=available,
            emitted=emitted,
        )
        or changed
    )
    try:
        running, available, samples = _openvpn_user_log_samples(now)
    except Exception:  # noqa: BLE001
        running, available, samples = True, False, []
    changed = (
        vpnlogmod.record_service_snapshot(
            state,
            "openvpn_user",
            samples,
            now=now,
            running=running,
            available=available,
            emitted=emitted,
            disconnect_reason="terminated",
        )
        or changed
    )
    try:
        running, available, samples = _openvpn_s2s_log_samples(now)
    except Exception:  # noqa: BLE001
        running, available, samples = True, False, []
    changed = (
        vpnlogmod.record_service_snapshot(
            state,
            "openvpn_s2s",
            samples,
            now=now,
            running=running,
            available=available,
            emitted=emitted,
            disconnect_reason="terminated",
        )
        or changed
    )
    try:
        samples, stop_keys, unavailable_keys = _openvpn_client_log_samples(state, now)
    except Exception:  # noqa: BLE001
        samples, stop_keys, unavailable_keys = [], set(), set()
    changed = (
        vpnlogmod.record_service_snapshot(
            state,
            "openvpn_client",
            samples,
            now=now,
            running=True,
            available=True,
            emitted=emitted,
            disconnect_reason="unreachable",
            stop_keys=stop_keys,
            unavailable_keys=unavailable_keys,
        )
        or changed
    )
    try:
        running, available, samples = _ipsec_log_samples(now)
    except Exception:  # noqa: BLE001
        running, available, samples = True, False, []
    changed = (
        vpnlogmod.record_service_snapshot(
            state,
            "ipsec",
            samples,
            now=now,
            running=running,
            available=available,
            emitted=emitted,
            disconnect_reason="unreachable",
        )
        or changed
    )
    return changed


def vpn_log_collect() -> dict:
    now = int(time.time())
    with _vpn_log_lock():
        state = _load_vpn_log()
        emitted: list[dict] = []
        changed = _vpn_log_collect_all(state, emitted, now)
        if changed:
            _persist_vpn_log(state, changed, emitted)
        counts = vpnlogmod.active_counts(state)
    return {"ok": True, **counts, "logged": len(emitted)}


def wg_show(interface: str = "wg0") -> str:
    name = str(interface or "wg0").strip().lower()
    if not wgmod.IFACE_RE.fullmatch(name):
        raise HelperError("Ungueltiges WireGuard-Interface")
    # NOTE: no "all" here - "wg show all dump" prefixes every line with the
    # interface name, which would shift all fields in the GUI parser.
    proc = run(["wg", "show", name, "dump"], timeout=15)
    if proc.returncode != 0:
        raise HelperError(proc.stderr.strip() or "wg show fehlgeschlagen")
    try:
        with _vpn_log_lock():
            log_state = _load_vpn_log()
            emitted: list[dict] = []
            samples = _wg_samples_from_dump(name, proc.stdout)
            if vpnlogmod.record_wireguard_snapshot(
                log_state, samples, only_interface=name, emitted=emitted
            ):
                _persist_vpn_log(log_state, True, emitted)
    except Exception:  # noqa: BLE001 - logging must never break wg show
        pass
    return proc.stdout


# --------------------------------------------------------------------------
# ipsec
# --------------------------------------------------------------------------
def _ipsec_configured_data(data: object) -> bool:
    if not isinstance(data, dict):
        return False
    return bool(str(data.get("psk") or "").strip() or data.get("connections"))


def _ensure_strongswan_stopped() -> None:
    run(["systemctl", "disable", "--now", "strongswan"], timeout=40)


def _ensure_strongswan_running() -> tuple[bool, str]:
    proc = run(["systemctl", "enable", "strongswan"], timeout=30)
    if proc.returncode != 0:
        return False, (proc.stderr.strip() or proc.stdout.strip() or "strongswan nicht aktivierbar")
    if service_state("strongswan") != "active":
        proc = run(["systemctl", "restart", "strongswan"], timeout=60)
        if proc.returncode != 0 or not _wait_unit("strongswan", 30):
            return False, (proc.stderr.strip() or proc.stdout.strip() or "strongSwan startet nicht")
    return True, ""


def apply_psk() -> dict:
    data = read_json(STATE / "ipsec.json", {})
    if not isinstance(data, dict):
        return {"ok": False, "error": "ipsec.json ist korrupt"}
    psk = str(data.get("psk", ""))
    if psk:
        if len(psk) < 8:
            return {"ok": False, "error": "PSK muss mindestens 8 Zeichen haben"}
        if any(ch in psk for ch in '"\\\n\r'):
            return {"ok": False, "error": 'PSK darf keine ", \\ oder Zeilenumbrueche enthalten'}

    psk_path = SWANCTL_DIR / "10-psk.conf"
    configured = _ipsec_configured_data(data)
    if not configured:
        psk_path.unlink(missing_ok=True)
        _ensure_strongswan_stopped()
        return {"ok": True, "enabled": False}
    SWANCTL_DIR.mkdir(parents=True, exist_ok=True)
    if psk:
        text = (
            "# generated by scutarius - IKEv1/IKEv2 pre-shared key\n"
            "secrets {\n"
            "    ike-fw01 {\n"
            f'        secret = "{psk}"\n'
            "    }\n"
            "}\n"
        )
        write_file(psk_path, text, 0o600)
    else:
        psk_path.unlink(missing_ok=True)
    running, error = _ensure_strongswan_running()
    if not running:
        return {"ok": False, "error": error}
    if psk:
        proc = run(["swanctl", "--load-creds"], timeout=30)
        if proc.returncode != 0:
            return {"ok": False, "error": proc.stderr.strip() or proc.stdout.strip()}
    return {"ok": True, "enabled": True}


def ipsec_reload() -> dict:
    try:
        data = read_json(STATE / "ipsec.json", {})
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    if not _ipsec_configured_data(data):
        _ensure_strongswan_stopped()
        return {"ok": True, "enabled": False}
    running, error = _ensure_strongswan_running()
    if not running:
        return {"ok": False, "error": error}
    proc = run(["swanctl", "--load-all"], timeout=30)
    if proc.returncode != 0:
        return {"ok": False, "error": proc.stderr.strip() or proc.stdout.strip()}
    return {"ok": True, "enabled": True}


def ipsec_status() -> str:
    try:
        data = read_json(STATE / "ipsec.json", {})
    except HelperError as exc:
        return f"IPsec-Status nicht lesbar: {exc}"
    if not _ipsec_configured_data(data):
        return (
            "IPsec ist deaktiviert (Standard). In der WebGUI unter IPsec eine "
            "Site-to-Site-Verbindung oder einen globalen PSK konfigurieren."
        )
    parts = []
    for title, args in (
        ("Verbindungen", ["swanctl", "--list-conns"]),
        ("SAs", ["swanctl", "--list-sas"]),
        ("VTI-Interfaces", ["ip", "-o", "link", "show", "type", "vti"]),
    ):
        proc = run(args, timeout=20)
        parts.append(f"### {title}\n{proc.stdout.strip() or '(keine)'}")
        if proc.returncode != 0 and proc.stderr.strip():
            parts.append(proc.stderr.strip())
    return "\n\n".join(parts)


def ipsec_active() -> dict:
    try:
        data = read_json(STATE / "ipsec.json", {})
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    if not isinstance(data, dict):
        return {"ok": False, "error": "ipsec.json ist korrupt"}
    configured = _ipsec_configured_data(data)
    service = service_state("strongswan")
    connections: dict[str, dict] = {}
    try:
        state = s2smod.normalize_state(copy.deepcopy(data))
        connections = {
            str(conn.get("name") or ""): conn
            for conn in state.get("connections") or []
            if conn.get("name")
        }
    except s2smod.S2sError:
        connections = {}
    empty = {
        "ok": True,
        "configured": configured,
        "service": service,
        "ikes": [],
        "sas": [],
        "summary": {"ikes": 0, "sas": 0},
    }
    if not configured or service != "active":
        return empty
    proc = run(["swanctl", "--list-sas"], timeout=20)
    if proc.returncode != 0:
        return {
            "ok": False,
            "error": proc.stderr.strip()
            or proc.stdout.strip()
            or "swanctl --list-sas fehlgeschlagen",
        }
    parsed = s2smod.parse_swanctl_sas(proc.stdout, now=int(time.time()))
    for ike in parsed.get("ikes") or []:
        conn = connections.get(str(ike.get("name") or ""))
        ike["mode"] = str(conn.get("mode") or "") if conn else ""
        ike["vti_if"] = str(conn.get("vti_if") or "") if conn else ""
        ike["configured"] = bool(conn)
    for sa in parsed.get("sas") or []:
        conn = connections.get(str(sa.get("connection") or ""))
        sa["mode"] = str(conn.get("mode") or "") if conn else ""
        sa["vti_if"] = str(conn.get("vti_if") or "") if conn else ""
    return {
        "ok": True,
        "configured": configured,
        "service": service,
        "ikes": parsed.get("ikes") or [],
        "sas": parsed.get("sas") or [],
        "summary": {
            "ikes": len(parsed.get("ikes") or []),
            "sas": len(parsed.get("sas") or []),
        },
    }


# --------------------------------------------------------------------------
# openconnect (ocserv) + groups + LDAP/AD
# --------------------------------------------------------------------------
def _chown_ocserv(path: Path, mode: int) -> None:
    try:
        shutil.chown(path, "root", "ocserv")
    except (OSError, LookupError) as exc:
        raise HelperError("Benutzer/Gruppe 'ocserv' fehlt - ist das Paket ocserv installiert?") from exc
    os.chmod(path, mode)


def _write_root_file(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    write_file(path, text, mode)
    try:
        shutil.chown(path, "root", "root")
    except (OSError, LookupError):
        pass
    os.chmod(path, mode)


def _ensure_ocserv_cert(cfg: dict) -> None:
    OCSERV_SSL_DIR.mkdir(parents=True, exist_ok=True)
    _chown_ocserv(OCSERV_SSL_DIR, 0o750)
    if (
        OCSERV_CERT.exists()
        and OCSERV_KEY.exists()
        and OCSERV_CERT.stat().st_size > 0
        and OCSERV_KEY.stat().st_size > 0
    ):
        _chown_ocserv(OCSERV_KEY, 0o640)
        _chown_ocserv(OCSERV_CERT, 0o640)
        return

    lan_ip = "192.168.56.10"
    try:
        lan_ip = str(ipaddress.ip_address(str(cfg.get("lan_ip") or lan_ip)))
    except ValueError:
        pass
    cert_tmp = OCSERV_SSL_DIR / ".server.crt.tmp"
    key_tmp = OCSERV_SSL_DIR / ".server.key.tmp"
    for path in (cert_tmp, key_tmp):
        path.unlink(missing_ok=True)
    proc = run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:3072",
            "-sha256",
            "-days",
            "825",
            "-nodes",
            "-keyout",
            str(key_tmp),
            "-out",
            str(cert_tmp),
            "-subj",
            "/CN=fw01",
            "-addext",
            f"subjectAltName=DNS:fw01,IP:{lan_ip}",
        ],
        timeout=60,
    )
    if proc.returncode != 0:
        for path in (cert_tmp, key_tmp):
            path.unlink(missing_ok=True)
        raise HelperError(
            "OpenConnect-Zertifikat: " + (proc.stderr.strip() or proc.stdout.strip())
        )
    _chown_ocserv(key_tmp, 0o640)
    _chown_ocserv(cert_tmp, 0o640)
    os.replace(key_tmp, OCSERV_KEY)
    os.replace(cert_tmp, OCSERV_CERT)


def _ensure_ocserv_passwd() -> None:
    OCSERV_PASSWD.parent.mkdir(parents=True, exist_ok=True)
    if not OCSERV_PASSWD.exists():
        write_file(OCSERV_PASSWD, "", 0o640)
    _chown_ocserv(OCSERV_PASSWD, 0o640)


def _load_groups_state(settings: dict) -> dict:
    raw = read_json(GROUPS_FILE, None)
    if raw is None:
        return ocmod.default_groups_state(
            settings["network"],
            settings.get("full_tunnel", True),
            settings.get("ipv6_network", ""),
        )
    try:
        return ocmod.normalize_groups_state(raw, settings.get("ipv6_network", ""))
    except ocmod.OpenConnectError as exc:
        raise HelperError(f"OpenConnect-Gruppen-Zustand ungueltig: {exc}") from exc


def _load_ldap_state(groups_state: dict) -> dict:
    raw = read_json(LDAP_FILE, None)
    if raw is None:
        raw = ocmod.default_ldap_settings()
    try:
        return ocmod.normalize_ldap_settings(raw, groups_state)
    except ocmod.OpenConnectError as exc:
        raise HelperError(f"LDAP-Zustand ungueltig: {exc}") from exc


def _load_radius_state(groups_state: dict) -> dict:
    raw = read_json(RADIUS_FILE, None)
    if raw is None:
        raw = ocmod.default_radius_settings()
    try:
        return ocmod.normalize_radius_settings(raw, groups_state)
    except ocmod.OpenConnectError as exc:
        raise HelperError(f"RADIUS-Zustand ungueltig: {exc}") from exc


def _load_totp_state() -> dict:
    raw = read_json(TOTP_FILE, None)
    if raw is None:
        raw = ocmod.default_totp_state()
    try:
        return ocmod.normalize_totp_state(raw)
    except ocmod.OpenConnectError as exc:
        raise HelperError(f"TOTP-Zustand ungueltig: {exc}") from exc


def _load_ntp_state() -> dict:
    raw = read_json(NTP_FILE, None)
    if raw is None:
        return systemconf.default_ntp()
    try:
        return systemconf.normalize_ntp(raw)
    except systemconf.SystemConfigError as exc:
        raise HelperError(f"NTP-Zustand ungueltig: {exc}") from exc


def _ocserv_cert_info() -> dict | None:
    if not OCSERV_CERT.exists():
        return None
    proc = run(
        [
            "openssl",
            "x509",
            "-in",
            str(OCSERV_CERT),
            "-noout",
            "-subject",
            "-enddate",
            "-fingerprint",
            "-sha256",
        ],
        timeout=15,
    )
    if proc.returncode != 0:
        return None
    info = {"subject": "", "not_after": "", "fingerprint_sha256": ""}
    for line in proc.stdout.splitlines():
        low = line.lower()
        if low.startswith("subject="):
            info["subject"] = line.split("=", 1)[1].strip()
        elif low.startswith("notafter="):
            info["not_after"] = line.split("=", 1)[1].strip()
        elif "fingerprint" in low and "=" in line:
            info["fingerprint_sha256"] = line.split("=", 1)[1].strip()
    return info


def _ocserv_passwd_entries() -> list[dict]:
    if not OCSERV_PASSWD.exists():
        return []
    try:
        text = OCSERV_PASSWD.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise HelperError(f"{OCSERV_PASSWD} nicht lesbar: {exc}") from exc
    entries: list[dict] = []
    seen: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        name = parts[0].strip()
        if not name or name in seen:
            continue
        seen.add(name)
        entries.append(
            {"username": name, "group_field": parts[1].strip(), "hash": parts[2]}
        )
    return entries


def _write_ocserv_passwd_entries(entries: list[dict]) -> None:
    text = "".join(
        f"{entry['username']}:{entry['group_field'] or '*'}:{entry['hash']}\n"
        for entry in entries
    )
    write_file(OCSERV_PASSWD, text, 0o640)
    _chown_ocserv(OCSERV_PASSWD, 0o640)


def _load_ocserv_hash_state() -> dict:
    try:
        raw = read_json(OPENCONNECT_HASH_FILE, None)
    except HelperError:
        raw = None
    return ochash.normalize_hash_state(raw)


def _save_ocserv_hash_state(state: dict) -> None:
    data = ochash.normalize_hash_state(state)
    write_file(
        OPENCONNECT_HASH_FILE,
        json.dumps(data, indent=2, ensure_ascii=False) + "\n",
        0o600,
    )
    try:
        shutil.chown(OPENCONNECT_HASH_FILE, "root", "root")
    except (OSError, LookupError):
        pass


def _remove_ocserv_hash(username: str) -> bool:
    state = _load_ocserv_hash_state()
    if username not in state["users"]:
        return False
    state["users"].pop(username, None)
    _save_ocserv_hash_state(state)
    return True


def _ocserv_users_public(groups_state: dict) -> list[dict]:
    mapping: dict[str, dict] = {}
    for group in groups_state["groups"]:
        unix = ocmod.group_unix_name(group["id"])
        mapping[unix] = {"id": group["id"], "label": group["label"]}
    default_unix = ocmod.group_unix_name("default")
    hash_users = _load_ocserv_hash_state()["users"]
    users: list[dict] = []
    for entry in _ocserv_passwd_entries():
        field = (entry["group_field"] or "").strip()
        if field in ("", "*"):
            unix = default_unix
        else:
            unix = field.split(",")[0].strip()
        info = mapping.get(unix)
        hash_entry = hash_users.get(entry["username"])
        users.append(
            {
                "username": entry["username"],
                "group": info["id"] if info else "",
                "group_label": info["label"] if info else "?",
                "unix_group": unix if info else "",
                "hash_type": hash_entry.get("type", "") if hash_entry else "",
                "hash_binding_username": (
                    hash_entry.get("binding_username", "") if hash_entry else ""
                ),
            }
        )
    return users


def _system_usernames() -> set[str]:
    names: set[str] = set()
    try:
        for line in Path("/etc/passwd").read_text(encoding="utf-8", errors="replace").splitlines():
            name = line.split(":", 1)[0].strip()
            if name:
                names.add(name)
    except OSError:
        pass
    return names


def _reserved_networks(
    cfg: dict, version: int = 4
) -> list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    reserved: list[tuple[str, str]] = []
    wg_list = cfg.get("wg_interfaces")
    wg_nets = [item.get("network") for item in wg_list if isinstance(item, dict)] if isinstance(wg_list, list) else []
    if not wg_nets and cfg.get("wg_net"):
        wg_nets = [cfg["wg_net"]]
    for wg_net in wg_nets:
        if wg_net:
            reserved.append(("WireGuard", str(wg_net)))
    raw = read_json(INTERFACES_FILE, None)
    if isinstance(raw, dict) and raw.get("adopted"):
        for item in raw.get("interfaces") or []:
            if not isinstance(item, dict) or item.get("zone") == "wan":
                continue
            label = str(item.get("name") or "Interface")
            for addr in item.get("addresses") or []:
                try:
                    net = ipaddress.ip_interface(str(addr)).network
                except ValueError:
                    continue
                reserved.append((label, str(net)))
    else:
        reserved.append(
            (str(cfg.get("lan_if", "lan0")), str(cfg.get("lan_net", "192.168.56.0/24")))
        )
    result: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
    for label, text in reserved:
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            continue
        if net.version == version:
            result.append((label, net))
    return result


def _validate_ocserv_pool(
    pool: ipaddress.IPv4Network | ipaddress.IPv6Network, cfg: dict
) -> None:
    what = "OpenConnect-Netz" if pool.version == 4 else "OpenConnect-IPv6-Netz"
    for label, net in _reserved_networks(cfg, pool.version):
        if pool.overlaps(net):
            raise HelperError(f"{what} {pool} ueberlappt mit {label} ({net})")


def _validate_group_networks(groups_state: dict, cfg: dict) -> None:
    reserved4 = _reserved_networks(cfg, 4)
    reserved6 = _reserved_networks(cfg, 6)
    for group in groups_state["groups"]:
        pool = ipaddress.ip_network(group["network"], strict=False)
        for label, net in reserved4:
            if pool.overlaps(net):
                raise HelperError(
                    f"IP-Pool der Gruppe {group['id']} ({pool}) ueberlappt mit {label} ({net})"
                )
        if group.get("ipv6_network"):
            pool6 = ipaddress.ip_network(group["ipv6_network"], strict=False)
            for label, net in reserved6:
                if pool6.overlaps(net):
                    raise HelperError(
                        f"IPv6-Pool der Gruppe {group['id']} ({pool6}) ueberlappt mit {label} ({net})"
                    )


def _internal_networks(cfg: dict, version: int = 4) -> list[str]:
    routes: list[str] = []
    raw = read_json(INTERFACES_FILE, None)
    if isinstance(raw, dict) and raw.get("adopted"):
        for item in raw.get("interfaces") or []:
            if not isinstance(item, dict) or item.get("zone") == "wan":
                continue
            for addr in item.get("addresses") or []:
                try:
                    iface = ipaddress.ip_interface(str(addr))
                except ValueError:
                    continue
                if iface.version != version:
                    continue
                cidr = str(iface.network)
                if cidr not in routes:
                    routes.append(cidr)
    if not routes and version == 4:
        try:
            lan_net = ipaddress.ip_network(str(cfg.get("lan_net", "192.168.56.0/24")), strict=False)
        except ValueError:
            lan_net = None
        if lan_net is not None and lan_net.version == 4:
            routes.append(str(lan_net))
    return routes


def _internal_v4_networks(cfg: dict) -> list[str]:
    return _internal_networks(cfg, 4)


def _ocserv_routes(settings: dict, cfg: dict) -> list[str]:
    if settings.get("full_tunnel", True):
        return ["default"]
    pool = ipaddress.ip_network(settings["network"], strict=False)
    internal = _internal_v4_networks(cfg)
    routes = [cidr for cidr in internal if not ipaddress.ip_network(cidr).overlaps(pool)]
    if not routes:
        routes = list(internal)
    ipv6_raw = str(settings.get("ipv6_network") or "").strip()
    if ipv6_raw:
        pool6 = ipaddress.ip_network(ipv6_raw, strict=False)
        for cidr in _internal_networks(cfg, 6):
            if ipaddress.ip_network(cidr).overlaps(pool6) or cidr in routes:
                continue
            routes.append(cidr)
    return routes


def _group_routes(group: dict, cfg: dict, ipv6_enabled: bool = True) -> list[str]:
    if group.get("full_tunnel", True):
        return ["default"]
    if group.get("routes"):
        routes = list(group["routes"])
        if not ipv6_enabled:
            routes = [route for route in routes if ":" not in str(route)]
        return routes
    pool = ipaddress.ip_network(group["network"], strict=False)
    internal = _internal_v4_networks(cfg)
    routes = [cidr for cidr in internal if not ipaddress.ip_network(cidr).overlaps(pool)]
    if not routes:
        routes = list(internal)
    if ipv6_enabled and group.get("ipv6_network"):
        pool6 = ipaddress.ip_network(group["ipv6_network"], strict=False)
        for cidr in _internal_networks(cfg, 6):
            if ipaddress.ip_network(cidr).overlaps(pool6) or cidr in routes:
                continue
            routes.append(cidr)
    return routes


@contextmanager
def _extrausers_lock():
    fd = os.open(str(EXTRAUSERS_LOCK), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _build_extrausers(
    groups_state: dict,
    ldap_state: dict,
    radius_state: dict | None,
    entries: list[dict],
) -> tuple[str, str]:
    unix_gid: dict[str, int] = {}
    group_lines: list[str] = []
    for idx, group in enumerate(groups_state["groups"]):
        unix = ocmod.group_unix_name(group["id"])
        gid = 40000 + idx
        unix_gid[unix] = gid
        group_lines.append(f"{unix}:x:{gid}:")
    default_unix = ocmod.group_unix_name("default")
    sysnames = _system_usernames()
    users: list[tuple[str, int]] = []
    seen: set[str] = set()
    for entry in entries:
        name = entry["username"]
        if name in sysnames:
            raise HelperError(f"Benutzername {name} kollidiert mit einem Systembenutzer")
        field = (entry.get("group_field") or "").strip()
        if field in ("", "*"):
            field = default_unix
        if field not in unix_gid:
            raise HelperError(f"Lokaler Benutzer {name} verweist auf unbekannte Gruppe {field!r}")
        if name not in seen:
            seen.add(name)
            users.append((name, unix_gid[field]))
    for source_name, mapping in (
        ("LDAP", ldap_state.get("user_groups") or {}),
        ("RADIUS", (radius_state or {}).get("user_groups") or {}),
    ):
        for name, group_id in sorted(
            mapping.items(), key=lambda kv: kv[0].casefold()
        ):
            if name in sysnames:
                raise HelperError(f"{source_name}-Benutzer {name} kollidiert mit einem Systembenutzer")
            unix = ocmod.group_unix_name(group_id)
            gid = unix_gid.get(unix)
            if gid is None:
                continue
            if name not in seen:
                seen.add(name)
                users.append((name, gid))
    passwd_lines = [
        f"{name}:x:{50000 + idx}:{gid}:scutarius-vpn:/nonexistent:/usr/sbin/nologin"
        for idx, (name, gid) in enumerate(users)
    ]
    return (
        "\n".join(group_lines) + "\n",
        ("\n".join(passwd_lines) + "\n") if passwd_lines else "",
    )


def _write_extrausers_text(group_text: str, passwd_text: str) -> None:
    try:
        EXTRAUSERS_DIR.mkdir(parents=True, exist_ok=True)
        try:
            shutil.chown(EXTRAUSERS_DIR, "root", "root")
        except (OSError, LookupError):
            pass
        os.chmod(EXTRAUSERS_DIR, 0o755)
    except OSError as exc:
        raise HelperError(f"extrausers-Verzeichnis: {exc}") from exc
    with _extrausers_lock():
        _write_root_file(EXTRAUSERS_GROUP, group_text, 0o644)
        _write_root_file(EXTRAUSERS_PASSWD, passwd_text, 0o644)


def _sync_extrausers_now() -> None:
    settings = _load_ocserv_state()
    groups_state = _load_groups_state(settings)
    ldap_state = _load_ldap_state(groups_state)
    radius_state = _load_radius_state(groups_state)
    entries = _ocserv_passwd_entries()
    group_text, passwd_text = _build_extrausers(
        groups_state, ldap_state, radius_state, entries
    )
    _write_extrausers_text(group_text, passwd_text)


def _write_config_per_group(
    groups_state: dict, cfg: dict, ipv6_enabled: bool = False
) -> None:
    OCSERV_GROUPS_DIR.mkdir(parents=True, exist_ok=True)
    try:
        shutil.chown(OCSERV_GROUPS_DIR, "root", "root")
    except (OSError, LookupError):
        pass
    os.chmod(OCSERV_GROUPS_DIR, 0o755)
    desired: set[str] = set()
    for group in groups_state["groups"]:
        unix = ocmod.group_unix_name(group["id"])
        desired.add(unix)
        text = ocmod.render_group_config(
            group, _group_routes(group, cfg, ipv6_enabled), ipv6_enabled=ipv6_enabled
        )
        _write_root_file(OCSERV_GROUPS_DIR / unix, text, 0o640)
    for path in OCSERV_GROUPS_DIR.iterdir():
        if path.is_file() and path.name.startswith("vpn-") and path.name not in desired:
            path.unlink(missing_ok=True)


def _snapshot_ocserv_files():
    files = [OCSERV_CONF, OCSERV_AUTH_JSON, PAM_OCSERV, EXTRAUSERS_PASSWD, EXTRAUSERS_GROUP, OCSERV_PASSWD]
    file_snap: dict[Path, tuple[bytes, int, int, int] | None] = {}
    for path in files:
        if path.exists():
            st = path.stat()
            file_snap[path] = (path.read_bytes(), st.st_mode & 0o777, st.st_uid, st.st_gid)
        else:
            file_snap[path] = None
    dir_snap: dict[Path, tuple[bytes, int, int, int]] = {}
    if OCSERV_GROUPS_DIR.exists():
        for path in OCSERV_GROUPS_DIR.iterdir():
            if path.is_file():
                st = path.stat()
                dir_snap[path] = (path.read_bytes(), st.st_mode & 0o777, st.st_uid, st.st_gid)
    return file_snap, dir_snap


def _restore_ocserv_snapshot(file_snap, dir_snap) -> None:
    def restore(path: Path, data: tuple[bytes, int, int, int]) -> None:
        raw, mode, uid, gid = data
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".restore.tmp")
        tmp.write_bytes(raw)
        os.chmod(tmp, mode)
        try:
            shutil.chown(tmp, uid, gid)
        except (OSError, LookupError):
            pass
        os.replace(tmp, path)

    for path, data in file_snap.items():
        if data is None:
            path.unlink(missing_ok=True)
        else:
            restore(path, data)
    if OCSERV_GROUPS_DIR.exists():
        for path in list(OCSERV_GROUPS_DIR.iterdir()):
            if path.is_file():
                path.unlink(missing_ok=True)
    for path, data in dir_snap.items():
        restore(path, data)


def _ensure_service_dropin(path: Path, text: str, unit: str) -> bool:
    """Disable systemd start-rate limiting for services restarted on each GUI
    change (rapid edits would otherwise hit StartLimitBurst)."""
    try:
        if path.exists() and path.read_text(encoding="utf-8") == text:
            return False
    except OSError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    write_file(path, text, 0o644)
    run(["systemctl", "daemon-reload"], timeout=30)
    run(["systemctl", "reset-failed", unit], timeout=15)
    return True


def _ensure_ocserv_dropin() -> bool:
    return _ensure_service_dropin(OCSERV_DROPIN, OCSERV_DROPIN_TEXT, "ocserv")


def _wait_ocserv(timeout: int = 15) -> bool:
    for _ in range(max(1, timeout * 2)):
        if service_state("ocserv") != "active":
            return False
        proc = run(["occtl", "-s", OCSERV_OCCTL_SOCKET, "show", "status"], timeout=5)
        if proc.returncode == 0:
            return True
        time.sleep(0.5)
    return False


def ocserv_apply() -> dict:
    cfg = config()
    raw = read_json(OPENCONNECT_FILE, None)
    settings = ocmod.default_settings() if raw is None else raw
    try:
        settings = ocmod.normalize_settings(settings)
        bind_ip = str(settings.get("bind_ip") or "").strip()
        if bind_ip:
            net_raw = read_json(INTERFACES_FILE, {})
            wan_ips = set()
            if isinstance(net_raw, dict):
                for _iface in net_raw.get("interfaces") or []:
                    if not isinstance(_iface, dict) or _iface.get("zone") != "wan":
                        continue
                    for _addr in _iface.get("addresses") or []:
                        try:
                            wan_ips.add(str(ipaddress.ip_interface(str(_addr)).ip))
                        except ValueError:
                            continue
            if bind_ip not in wan_ips:
                raise HelperError(
                    f"OpenConnect-Bind-IP {bind_ip} ist keiner WAN-Schnittstelle zugewiesen"
                )
        pool = ipaddress.ip_network(settings["network"], strict=False)
        _validate_ocserv_pool(pool, cfg)
        ipv6_enabled = bool(settings.get("ipv6_network"))
        if ipv6_enabled:
            _validate_ocserv_pool(
                ipaddress.ip_network(settings["ipv6_network"], strict=False), cfg
            )
        groups_state = _load_groups_state(settings)
        _validate_group_networks(groups_state, cfg)
        ldap_state = _load_ldap_state(groups_state)
        radius_state = _load_radius_state(groups_state)
        totp_state = _load_totp_state()
        if ldap_state.get("enabled") and ldap_state.get("ca_cert"):
            ca_path = Path(ldap_state["ca_cert"])
            if not ca_path.is_file() or not os.access(ca_path, os.R_OK):
                raise HelperError(f"CA-Zertifikat {ca_path} nicht gefunden oder nicht lesbar")
        if settings.get("enabled"):
            if not VPN_AUTH_SCRIPT.exists():
                raise HelperError(f"{VPN_AUTH_SCRIPT} fehlt")
            os.chmod(VPN_AUTH_SCRIPT, 0o755)
        _ensure_ocserv_cert(cfg)
        _ensure_ocserv_passwd()

        valid_unix = {ocmod.group_unix_name(g["id"]) for g in groups_state["groups"]}
        default_unix = ocmod.group_unix_name("default")
        sysnames = _system_usernames()
        entries = _ocserv_passwd_entries()
        migrated = False
        normalised_entries: list[dict] = []
        for entry in entries:
            name = entry["username"]
            if name in sysnames:
                raise HelperError(f"Benutzername {name} kollidiert mit einem Systembenutzer")
            field = (entry.get("group_field") or "").strip()
            if field in ("", "*"):
                field = default_unix
                migrated = True
            elif field not in valid_unix:
                raise HelperError(
                    f"Lokaler Benutzer {name} verweist auf unbekannte Gruppe {field!r}"
                )
            item = dict(entry)
            item["group_field"] = field
            normalised_entries.append(item)
        for name in ldap_state.get("user_groups") or {}:
            if name in sysnames:
                raise HelperError(f"LDAP-Benutzer {name} kollidiert mit einem Systembenutzer")
        for name in radius_state.get("user_groups") or {}:
            if name in sysnames:
                raise HelperError(f"RADIUS-Benutzer {name} kollidiert mit einem Systembenutzer")
        for entry in totp_state.get("entries") or []:
            if entry["username"] in sysnames:
                raise HelperError(
                    f"TOTP-Benutzer {entry['username']} kollidiert mit einem Systembenutzer"
                )

        routes = _ocserv_routes(settings, cfg)
        config_text = ocmod.render_config(settings, routes, groups_state["groups"])
        auth_text = ocmod.render_auth_config(
            groups_state, ldap_state, radius_state, totp_state, settings
        )
        pam_text = ocmod.pam_ocserv_config()
        group_text, passwd_text = _build_extrausers(
            groups_state, ldap_state, radius_state, normalised_entries
        )
        dnsmasq_update: tuple[str, int] | None = None
        net_state = _load_network_state()
        if net_state is not None:
            dns_text, dns_active = ifaces.render_dnsmasq(
                net_state, include_vpn=bool(settings["enabled"])
            )
            _dnsmasq_test(dns_text)
            dnsmasq_update = (dns_text, dns_active)
    except (ocmod.OpenConnectError, ifaces.InterfaceError, HelperError) as exc:
        return {"ok": False, "error": str(exc)}

    candidate = Path("/run/scutarius-ocserv.conf")
    write_file(candidate, config_text, 0o600)
    check = run(["ocserv", "-t", "-c", str(candidate)], timeout=30)
    if check.returncode != 0:
        lines = [line.strip() for line in (check.stderr or check.stdout).splitlines() if line.strip()]
        return {
            "ok": False,
            "error": "ocserv -t: " + (" | ".join(lines[-3:]) or "Konfiguration ungueltig"),
        }

    was_active = service_state("ocserv") == "active"
    file_snap, dir_snap = _snapshot_ocserv_files()

    def restore_old() -> None:
        _restore_ocserv_snapshot(file_snap, dir_snap)
        if was_active:
            _ensure_ocserv_dropin()
            run(["systemctl", "reset-failed", "ocserv"], timeout=15)
            run(["systemctl", "restart", "ocserv"], timeout=45)
        else:
            run(["systemctl", "stop", "ocserv"], timeout=30)

    try:
        if migrated:
            _write_ocserv_passwd_entries(normalised_entries)
        _write_root_file(OCSERV_CONF, config_text, 0o640)
        _write_config_per_group(groups_state, cfg, ipv6_enabled)
        _write_root_file(OCSERV_AUTH_JSON, auth_text, 0o600)
        _write_root_file(PAM_OCSERV, pam_text, 0o644)
        _write_extrausers_text(group_text, passwd_text)
    except Exception as exc:  # noqa: BLE001 - rollback on any write failure
        restore_old()
        return {"ok": False, "error": f"OpenConnect-Konfiguration nicht schreibbar: {exc}"}

    _ensure_ocserv_dropin()
    if settings["enabled"]:
        run(["systemctl", "enable", "ocserv"], timeout=30)
        run(["systemctl", "reset-failed", "ocserv"], timeout=15)
        restart = run(["systemctl", "restart", "ocserv"], timeout=60)
        if restart.returncode != 0 or not _wait_ocserv(15):
            journal = run(
                ["journalctl", "-u", "ocserv", "-n", "8", "--no-pager", "-o", "cat"],
                timeout=15,
            ).stdout.strip()
            detail = restart.stderr.strip() or (journal.splitlines()[-1] if journal else "")
            if not detail:
                detail = f"Status {service_state('ocserv')}"
            restore_old()
            return {"ok": False, "error": f"ocserv startet nicht: {detail}"}
    else:
        run(["systemctl", "disable", "--now", "ocserv"], timeout=60)

    if dnsmasq_update is not None:
        dns_text, dns_active = dnsmasq_update
        write_file(DNSMASQ_CONF, dns_text, 0o644)
        if dns_active:
            run(["systemctl", "enable", "dnsmasq"], timeout=30)
            run(["systemctl", "restart", "dnsmasq"], timeout=60)
            if not _wait_unit("dnsmasq", 20):
                restore_old()
                return {"ok": False, "error": "dnsmasq startet nicht"}
        else:
            run(["systemctl", "disable", "--now", "dnsmasq"], timeout=60)

    fw = apply_firewall()
    if not fw.get("ok"):
        restore_old()
        return {"ok": False, "error": "Firewall: " + str(fw.get("error"))}

    home_result = _sync_suricata_home_net()
    if not home_result.get("ok"):
        restore_old()
        return {
            "ok": False,
            "error": "Suricata HOME_NET: "
            + str(home_result.get("error") or "unbekannter Fehler"),
        }

    return {
        "ok": True,
        "enabled": bool(settings["enabled"]),
        "port": settings["port"],
        "network": settings["network"],
        "ipv6_network": settings.get("ipv6_network", ""),
        "routes": routes,
        "groups": len(groups_state["groups"]),
        "ldap_enabled": bool(ldap_state.get("enabled")),
        "radius_enabled": bool(radius_state.get("enabled")),
        "totp_entries": len(totp_state.get("entries") or []),
        "service": service_state("ocserv"),
    }


def _vpn_auth_state_raw() -> dict:
    try:
        raw = read_json(VPN_AUTH_STATE_FILE, None)
    except HelperError:
        raw = None
    if not isinstance(raw, dict):
        raw = {}
    failures = raw.get("failures") if isinstance(raw.get("failures"), dict) else {}
    locked = raw.get("locked") if isinstance(raw.get("locked"), dict) else {}
    events = raw.get("events") if isinstance(raw.get("events"), list) else []
    return {"version": 1, "failures": failures, "locked": locked, "events": events}


def _vpn_auth_state_view() -> dict:
    state = _vpn_auth_state_raw()
    now = int(time.time())
    lockouts: list[dict] = []
    for ip, entry in (state.get("locked") or {}).items():
        if not isinstance(entry, dict):
            continue
        try:
            until = int(entry.get("until") or 0)
        except (TypeError, ValueError):
            until = 0
        if until <= now:
            continue
        lockouts.append(
            {
                "ip": str(ip),
                "user": str(entry.get("user") or ""),
                "attempts": int(entry.get("attempts") or 0),
                "since": int(entry.get("since") or 0),
                "until": until,
                "remaining_s": until - now,
            }
        )
    lockouts.sort(key=lambda item: item.get("until", 0), reverse=True)
    events = [
        event
        for event in (state.get("events") or [])
        if isinstance(event, dict)
        and event.get("type") in ("auth_fail", "auth_blocked", "unblock")
    ]
    return {"events": events[-500:], "lockouts": lockouts}


def _save_vpn_auth_state(state: dict) -> None:
    VPN_AUTH_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    write_file(
        VPN_AUTH_STATE_FILE,
        json.dumps(state, indent=2, ensure_ascii=False) + "\n",
        0o640,
    )
    try:
        shutil.chown(VPN_AUTH_STATE_FILE, "root", "scutarius")
    except (OSError, LookupError):
        pass


def vpn_auth_unban(ip: str) -> dict:
    text = str(ip or "").strip()
    try:
        address = ipaddress.ip_address(text)
    except ValueError as exc:
        return {"ok": False, "error": "Ungueltige IP-Adresse"}
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    ip = str(address)
    VPN_AUTH_LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(VPN_AUTH_LOCK_FILE), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        state = _vpn_auth_state_raw()
        removed_lock = bool((state.get("locked") or {}).pop(ip, None))
        removed_fail = bool((state.get("failures") or {}).pop(ip, None))
        state.setdefault("events", []).append(
            {
                "service": "openconnect",
                "type": "unblock",
                "time": int(time.time()),
                "ip": ip,
                "user": "",
                "reason": "manual",
            }
        )
        events = state.get("events") or []
        if len(events) > 500:
            del events[: len(events) - 500]
        _save_vpn_auth_state(state)
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
    run(["occtl", "-s", str(OCSERV_OCCTL_SOCKET), "unban", "ip", ip], timeout=10)
    return {"ok": True, "ip": ip, "removed_lock": removed_lock, "removed_failures": removed_fail}


def ocserv_disconnect(session_id: str, username: str = "") -> dict:
    ident = str(session_id or "").strip()
    user = str(username or "").strip()
    cmd: list[str]
    if ident:
        if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}", ident):
            return {"ok": False, "error": "Ungueltige Sitzungs-ID"}
        cmd = ["occtl", "-s", str(OCSERV_OCCTL_SOCKET), "disconnect", "id", ident]
    elif user:
        if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", user):
            return {"ok": False, "error": "Ungueltiger Benutzername"}
        cmd = ["occtl", "-s", str(OCSERV_OCCTL_SOCKET), "disconnect", "user", user]
    else:
        return {"ok": False, "error": "Sitzungs-ID oder Benutzername fehlt"}
    proc = run(cmd, timeout=15)
    if proc.returncode != 0:
        return {
            "ok": False,
            "error": (proc.stderr.strip() or proc.stdout.strip() or "occtl disconnect fehlgeschlagen")[:300],
        }
    return {"ok": True, "output": (proc.stdout or "").strip()[:200]}


def ocserv_status() -> dict:
    cfg = config()
    errors: list[str] = []
    raw = read_json(OPENCONNECT_FILE, None)
    if raw is None:
        settings = ocmod.default_settings()
    else:
        try:
            settings = ocmod.normalize_settings(raw)
        except ocmod.OpenConnectError as exc:
            errors.append(str(exc))
            settings = ocmod.default_settings()
    try:
        groups_state = _load_groups_state(settings)
    except (ocmod.OpenConnectError, HelperError) as exc:
        errors.append(str(exc))
        groups_state = ocmod.default_groups_state(
            settings["network"],
            settings.get("full_tunnel", True),
            settings.get("ipv6_network", ""),
        )
    try:
        ldap_state = _load_ldap_state(groups_state)
    except (ocmod.OpenConnectError, HelperError) as exc:
        errors.append(str(exc))
        ldap_state = ocmod.default_ldap_settings()
    try:
        radius_state = _load_radius_state(groups_state)
    except (ocmod.OpenConnectError, HelperError) as exc:
        errors.append(str(exc))
        radius_state = ocmod.default_radius_settings()
    try:
        totp_state = _load_totp_state()
    except (ocmod.OpenConnectError, HelperError) as exc:
        errors.append(str(exc))
        totp_state = ocmod.default_totp_state()
    try:
        routes = _ocserv_routes(settings, cfg)
    except (ValueError, HelperError):
        routes = []

    state = service_state("ocserv")
    enabled_state = run(["systemctl", "is-enabled", "ocserv"], timeout=10).stdout.strip() or "disabled"
    version = ""
    ver = run(["ocserv", "--version"], timeout=10)
    if ver.returncode == 0:
        lines = (ver.stdout or ver.stderr).strip().splitlines()
        if lines:
            version = lines[0]

    users_public = _ocserv_users_public(groups_state) if OCSERV_PASSWD.exists() else []
    unix_labels = {
        ocmod.group_unix_name(g["id"]): g["label"] for g in groups_state["groups"]
    }
    sessions: list[dict] = []
    session_error = ""
    occtl_info = None
    if state == "active":
        proc = run(
            ["occtl", "-s", OCSERV_OCCTL_SOCKET, "--json", "show", "users"],
            timeout=10,
        )
        if proc.returncode != 0:
            session_error = (proc.stderr or proc.stdout).strip() or "occtl fehlgeschlagen"
        else:
            try:
                data = json.loads(proc.stdout or "[]")
                if isinstance(data, dict):
                    data = data.get("users") or data.get("Users") or []
                for entry in data if isinstance(data, list) else []:
                    if not isinstance(entry, dict):
                        continue
                    raw_since = entry.get("raw_connected_at") or 0
                    try:
                        raw_since = int(raw_since)
                    except (TypeError, ValueError):
                        raw_since = 0
                    group_raw = str(entry.get("Groupname", "") or "")
                    sessions.append(
                        {
                            "id": entry.get("ID", ""),
                            "user": entry.get("Username", ""),
                            "group": group_raw,
                            "group_label": unix_labels.get(group_raw, group_raw),
                            "remote_ip": entry.get("Remote IP", ""),
                            "vpn_ip": entry.get("IPv4", ""),
                            "device": entry.get("Device", ""),
                            "connected_at": entry.get("Connected at", ""),
                            "connected_since": str(entry.get("_Connected at", "")).strip(),
                            "raw_connected_at": raw_since,
                            "state": entry.get("State", ""),
                            "rx": entry.get("_RX") or entry.get("RX", ""),
                            "tx": entry.get("_TX") or entry.get("TX", ""),
                            "dtls": entry.get("DTLS cipher", ""),
                            "tls": entry.get("TLS ciphersuite", ""),
                            "user_agent": entry.get("User-Agent", ""),
                        }
                    )
            except ValueError:
                session_error = "occtl-Antwort nicht lesbar"
        sp = run(
            ["occtl", "-s", OCSERV_OCCTL_SOCKET, "--json", "show", "status"],
            timeout=10,
        )
        if sp.returncode == 0:
            try:
                st = json.loads(sp.stdout or "{}")
                if isinstance(st, dict):
                    occtl_info = {
                        "status": st.get("Status", ""),
                        "uptime": st.get("uptime", 0),
                        "active_sessions": st.get("Active sessions", 0),
                        "total_sessions": st.get("Total sessions", 0),
                    }
            except ValueError:
                pass

    try:
        log_state = _load_vpn_log()
        changed = vpnlogmod.record_openconnect_snapshot(
            log_state,
            sessions,
            running=(state == "active"),
            available=not bool(session_error),
        )
        if changed:
            _save_vpn_log(log_state)
    except Exception:  # noqa: BLE001
        pass
    return {
        "ok": True,
        "settings": settings,
        "service": {"state": state, "enabled": enabled_state, "version": version},
        "users": users_public,
        "sessions": sessions,
        "session_error": session_error,
        "occtl": occtl_info,
        "routes": routes,
        "certificate": _ocserv_cert_info(),
        "config_file": str(OCSERV_CONF),
        "passwd_file": str(OCSERV_PASSWD),
        "auth": _vpn_auth_state_view(),
        "groups_count": len(groups_state["groups"]),
        "ldap_enabled": bool(ldap_state.get("enabled")),
        "radius_enabled": bool(radius_state.get("enabled")),
        "totp_entries": len(totp_state.get("entries") or []),
        "errors": errors,
    }


def ocserv_radius_test() -> dict:
    raw = read_json(OPENCONNECT_FILE, None)
    settings = ocmod.default_settings() if raw is None else raw
    try:
        settings = ocmod.normalize_settings(settings)
        groups_state = _load_groups_state(settings)
        radius_state = _load_radius_state(groups_state)
    except (ocmod.OpenConnectError, HelperError) as exc:
        return {"ok": False, "error": str(exc)}
    if not radius_state.get("enabled"):
        return {"ok": False, "error": "RADIUS ist deaktiviert"}
    if not radius_state.get("server") or not radius_state.get("secret"):
        return {"ok": False, "error": "RADIUS-Server oder Secret fehlt"}
    if not VPN_AUTH_SCRIPT.exists():
        return {"ok": False, "error": f"{VPN_AUTH_SCRIPT} fehlt"}
    proc = run(
        ["/usr/bin/python3", str(VPN_AUTH_SCRIPT), "--test-radius"], timeout=60
    )
    output = (proc.stdout or "").strip() or (proc.stderr or "").strip()
    if proc.returncode != 0:
        return {"ok": False, "error": output or "RADIUS-Test fehlgeschlagen"}
    return {"ok": True, "message": output or "RADIUS erreichbar"}


def ocserv_ldap_test() -> dict:
    raw = read_json(OPENCONNECT_FILE, None)
    settings = ocmod.default_settings() if raw is None else raw
    try:
        settings = ocmod.normalize_settings(settings)
        groups_state = _load_groups_state(settings)
        ldap_state = _load_ldap_state(groups_state)
    except (ocmod.OpenConnectError, HelperError) as exc:
        return {"ok": False, "error": str(exc)}
    if not ldap_state.get("enabled"):
        return {"ok": False, "error": "LDAP/AD ist deaktiviert"}
    if not VPN_AUTH_SCRIPT.exists():
        return {"ok": False, "error": f"{VPN_AUTH_SCRIPT} fehlt"}
    proc = run(["/usr/bin/python3", str(VPN_AUTH_SCRIPT), "--test"], timeout=25)
    output = (proc.stdout or "").strip() or (proc.stderr or "").strip()
    if proc.returncode != 0:
        return {"ok": False, "error": output or "LDAP-Test fehlgeschlagen"}
    return {"ok": True, "message": output or "Verbindung erfolgreich"}


def ocserv_user_set(username: str, password: str, group_id: str = "default") -> dict:
    try:
        name = ocmod.normalize_username(username)
        gid = ocmod.normalize_group_id(group_id)
    except ocmod.OpenConnectError as exc:
        return {"ok": False, "error": str(exc)}
    settings = _load_ocserv_state()
    groups_state = _load_groups_state(settings)
    group_ids = {g["id"] for g in groups_state["groups"]}
    if gid not in group_ids:
        return {"ok": False, "error": f"Gruppe {gid} existiert nicht"}
    if name in _system_usernames():
        return {"ok": False, "error": f"Benutzername {name} ist ein Systembenutzer und nicht erlaubt"}
    _ensure_ocserv_passwd()
    entries = _ocserv_passwd_entries()
    exists = any(entry["username"] == name for entry in entries)
    unix_group = ocmod.group_unix_name(gid)

    if not password:
        if not exists:
            return {"ok": False, "error": "Passwort muss mindestens 8 Zeichen haben"}
        changed = False
        for entry in entries:
            if entry["username"] == name:
                entry["group_field"] = unix_group
                changed = True
                break
        if not changed:
            return {"ok": False, "error": f"Benutzer {name} nicht gefunden"}
        _write_ocserv_passwd_entries(entries)
    else:
        try:
            secret = ocmod.validate_password(password)
        except ocmod.OpenConnectError as exc:
            return {"ok": False, "error": str(exc)}
        snap = _snapshot_paths([OCSERV_PASSWD, OPENCONNECT_HASH_FILE])
        proc = run(
            ["ocpasswd", "-c", str(OCSERV_PASSWD), "-g", unix_group, name],
            timeout=20,
            input_text=f"{secret}\n{secret}\n",
        )
        if proc.returncode != 0:
            return {
                "ok": False,
                "error": "ocpasswd fehlgeschlagen: " + (proc.stderr.strip() or proc.stdout.strip()),
            }
        try:
            _chown_ocserv(OCSERV_PASSWD, 0o640)
            _remove_ocserv_hash(name)
        except OSError as exc:
            _restore_paths(snap)
            _chown_ocserv(OCSERV_PASSWD, 0o640)
            return {"ok": False, "error": f"Passwort konnte nicht gespeichert werden: {exc}"}

    try:
        _sync_extrausers_now()
    except HelperError:
        pass
    return {"ok": True, "user": name, "users": _ocserv_users_public(groups_state)}


def ocserv_user_set_hash(
    username: str,
    hash_value: str,
    hash_type: str,
    group_id: str = "default",
    binding_username: str = "",
) -> dict:
    try:
        name = ocmod.normalize_username(username)
        gid = ocmod.normalize_group_id(group_id)
    except ocmod.OpenConnectError as exc:
        return {"ok": False, "error": str(exc)}
    settings = _load_ocserv_state()
    groups_state = _load_groups_state(settings)
    group_ids = {g["id"] for g in groups_state["groups"]}
    if gid not in group_ids:
        return {"ok": False, "error": f"Gruppe {gid} existiert nicht"}
    if name in _system_usernames():
        return {"ok": False, "error": f"Benutzername {name} ist ein Systembenutzer und nicht erlaubt"}
    try:
        record = ochash.normalize_hash_record(
            hash_type,
            hash_value,
            binding_username or name,
            username=name,
        )
    except ochash.HashError as exc:
        return {"ok": False, "error": str(exc)}
    _ensure_ocserv_passwd()
    unix_group = ocmod.group_unix_name(gid)
    placeholder = secrets.token_urlsafe(32)
    snap = _snapshot_paths([OCSERV_PASSWD, OPENCONNECT_HASH_FILE])
    try:
        proc = run(
            ["ocpasswd", "-c", str(OCSERV_PASSWD), "-g", unix_group, name],
            timeout=20,
            input_text=f"{placeholder}\n{placeholder}\n",
        )
        if proc.returncode != 0:
            raise HelperError(
                "ocpasswd fehlgeschlagen: "
                + (proc.stderr.strip() or proc.stdout.strip())
            )
        _chown_ocserv(OCSERV_PASSWD, 0o640)
        state = _load_ocserv_hash_state()
        state["users"][name] = record
        _save_ocserv_hash_state(state)
        _sync_extrausers_now()
    except (OSError, HelperError, ocmod.OpenConnectError) as exc:
        _restore_paths(snap)
        _chown_ocserv(OCSERV_PASSWD, 0o640)
        try:
            _sync_extrausers_now()
        except HelperError:
            pass
        return {"ok": False, "error": f"Hash konnte nicht gespeichert werden: {exc}"}
    return {
        "ok": True,
        "user": name,
        "hash_type": record["type"],
        "users": _ocserv_users_public(groups_state),
    }


def ocserv_user_rename(username: str, new_username: str) -> dict:
    try:
        old = ocmod.normalize_username(username)
        new = ocmod.normalize_username(new_username)
    except ocmod.OpenConnectError as exc:
        return {"ok": False, "error": str(exc)}
    if old == new:
        return {"ok": False, "error": "Neuer Benutzername entspricht dem bisherigen Benutzernamen"}
    _ensure_ocserv_passwd()
    entries = _ocserv_passwd_entries()
    if not any(entry["username"] == old for entry in entries):
        return {"ok": False, "error": f"Benutzer {old} nicht gefunden"}
    if any(entry["username"] == new for entry in entries):
        return {"ok": False, "error": f"Benutzer {new} existiert bereits"}
    if new in _system_usernames():
        return {
            "ok": False,
            "error": f"Benutzername {new} ist ein Systembenutzer und nicht erlaubt",
        }
    totp_new = None
    totp_raw = read_json(TOTP_FILE, None)
    if isinstance(totp_raw, dict):
        raw_entries = totp_raw.get("entries") if isinstance(totp_raw.get("entries"), list) else []
        has_old = any(
            isinstance(entry, dict)
            and str(entry.get("username", "")).casefold() == old.casefold()
            for entry in raw_entries
        )
        if has_old:
            if any(
                isinstance(entry, dict)
                and str(entry.get("username", "")).casefold() == new.casefold()
                and str(entry.get("username", "")).casefold() != old.casefold()
                for entry in raw_entries
            ):
                return {
                    "ok": False,
                    "error": f"TOTP-Eintrag fuer {new} existiert bereits",
                }
            renamed_entries = []
            for entry in raw_entries:
                if (
                    isinstance(entry, dict)
                    and str(entry.get("username", "")).casefold() == old.casefold()
                ):
                    item = dict(entry)
                    item["username"] = new
                    renamed_entries.append(item)
                else:
                    renamed_entries.append(entry)
            try:
                totp_new = ocmod.normalize_totp_state({"entries": renamed_entries})
            except ocmod.OpenConnectError as exc:
                return {"ok": False, "error": f"TOTP-Eintrag: {exc}"}
    hash_state = _load_ocserv_hash_state()
    hash_changed = old in hash_state["users"]
    if hash_changed and new in hash_state["users"]:
        return {"ok": False, "error": f"Hash-Eintrag fuer {new} existiert bereits"}
    if hash_changed:
        hash_state = ochash.rename_user_hash(hash_state, old, new)
    snap = _snapshot_paths([OCSERV_PASSWD, TOTP_FILE, OPENCONNECT_HASH_FILE])
    try:
        updated_entries = []
        for entry in entries:
            item = dict(entry)
            if item["username"] == old:
                item["username"] = new
            updated_entries.append(item)
        _write_ocserv_passwd_entries(updated_entries)
        if totp_new is not None:
            write_file(
                TOTP_FILE,
                json.dumps(totp_new, indent=2, ensure_ascii=False) + "\n",
                0o600,
            )
            _chown_scutarius(TOTP_FILE)
        if hash_changed:
            _save_ocserv_hash_state(hash_state)
        _sync_extrausers_now()
    except (OSError, HelperError, ocmod.OpenConnectError) as exc:
        _restore_paths(snap)
        try:
            _sync_extrausers_now()
        except HelperError:
            pass
        return {"ok": False, "error": f"Umbenennen fehlgeschlagen: {exc}"}
    applied = ocserv_apply()
    if not applied.get("ok"):
        _restore_paths(snap)
        try:
            _sync_extrausers_now()
        except HelperError:
            pass
        return {
            "ok": False,
            "error": "OpenConnect-Konfiguration konnte nicht angewendet werden: "
            + str(applied.get("error", "unbekannter Fehler")),
        }
    if service_state("ocserv") == "active":
        run(["occtl", "-s", OCSERV_OCCTL_SOCKET, "disconnect", "user", old], timeout=10)
    settings = _load_ocserv_state()
    groups_state = _load_groups_state(settings)
    return {
        "ok": True,
        "old_username": old,
        "user": new,
        "users": _ocserv_users_public(groups_state),
    }


def ocserv_user_delete(username: str) -> dict:
    try:
        name = ocmod.normalize_username(username)
    except ocmod.OpenConnectError as exc:
        return {"ok": False, "error": str(exc)}
    entries = _ocserv_passwd_entries()
    if not any(entry["username"] == name for entry in entries):
        return {"ok": False, "error": f"Benutzer {name} nicht gefunden"}
    snap = _snapshot_paths([OCSERV_PASSWD, OPENCONNECT_HASH_FILE])
    proc = run(["ocpasswd", "-c", str(OCSERV_PASSWD), "-d", name], timeout=20)
    if proc.returncode != 0:
        return {
            "ok": False,
            "error": "ocpasswd fehlgeschlagen: " + (proc.stderr.strip() or proc.stdout.strip()),
        }
    try:
        _chown_ocserv(OCSERV_PASSWD, 0o640)
        _remove_ocserv_hash(name)
    except OSError as exc:
        _restore_paths(snap)
        _chown_ocserv(OCSERV_PASSWD, 0o640)
        return {"ok": False, "error": f"Loeschen fehlgeschlagen: {exc}"}
    try:
        _sync_extrausers_now()
    except HelperError:
        pass
    if service_state("ocserv") == "active":
        run(["occtl", "-s", OCSERV_OCCTL_SOCKET, "disconnect", "user", name], timeout=10)
    settings = _load_ocserv_state()
    groups_state = _load_groups_state(settings)
    return {"ok": True, "user": name, "users": _ocserv_users_public(groups_state)}


# --------------------------------------------------------------------------
# suricata
# --------------------------------------------------------------------------
def _eve_tail_events(
    limit: int,
    event_type: str = "",
    skip_stats: bool = True,
    chunk_size: int = 256 * 1024,
    max_bytes: int = 64 * 1024 * 1024,
) -> list[dict]:
    """Read the newest matching raw EVE JSON events from the end of eve.json.

    Reads backwards in chunks and stops once enough matching events are found
    or max_bytes were inspected, so huge gaps caused by frequent stats events
    do not hide alerts/events and do not scan an unbounded log. Stats lines
    are skipped cheaply before JSON parsing. Returns events newest first.
    """
    wanted = str(event_type or "").strip().lower()
    count = max(1, min(int(limit), 500))
    if not SURICATA_EVE.exists():
        return []
    collected: list[dict] = []
    scanned = 0
    with open(SURICATA_EVE, "rb") as handle:
        handle.seek(0, os.SEEK_END)
        pos = handle.tell()
        carry = b""
        while pos > 0 and len(collected) < count and scanned < max_bytes:
            read_size = min(chunk_size, pos, max_bytes - scanned)
            if read_size <= 0:
                break
            pos -= read_size
            scanned += read_size
            handle.seek(pos)
            data = handle.read(read_size) + carry
            lines = data.split(b"\n")
            if pos > 0:
                carry = lines[0]
                lines = lines[1:]
            else:
                carry = b""
            for raw_line in reversed(lines):
                line = raw_line.strip()
                if not line.startswith(b"{"):
                    continue
                if skip_stats and not wanted and b'"event_type":"stats"' in line:
                    continue
                try:
                    event = json.loads(line.decode("utf-8", "replace"))
                except ValueError:
                    continue
                if not isinstance(event, dict):
                    continue
                etype = str(event.get("event_type") or "").lower()
                if wanted and etype != wanted:
                    continue
                if skip_stats and not wanted and etype == "stats":
                    continue
                collected.append(event)
                if len(collected) >= count:
                    break
    return collected


def _eve_interfaces() -> list[dict]:
    try:
        raw_state = read_json(INTERFACES_FILE, {})
    except HelperError:
        raw_state = {}
    items: list[dict] = []
    by_name: dict[str, dict] = {}
    for raw in raw_state.get("interfaces", []) if isinstance(raw_state, dict) else []:
        if isinstance(raw, dict) and raw.get("name"):
            entry = {"name": str(raw["name"]), "addresses": list(raw.get("addresses") or [])}
            items.append(entry)
            by_name[entry["name"]] = entry

    def add_address(name: str, address: str) -> None:
        if not name or not address:
            return
        entry = by_name.get(name)
        if entry is None:
            entry = {"name": name, "addresses": []}
            by_name[name] = entry
            items.append(entry)
        if address not in entry["addresses"]:
            entry["addresses"].append(address)

    try:
        for link in ifaces.inventory():
            for address in link.get("addresses") or []:
                add_address(str(link.get("name") or ""), str(address))
    except Exception:  # noqa: BLE001
        pass
    for flag in ("-4", "-6"):
        try:
            proc = run(["ip", "-j", flag, "route", "show"], timeout=10)
        except Exception:  # noqa: BLE001
            continue
        if proc.returncode != 0:
            continue
        try:
            routes = json.loads(proc.stdout or "[]")
        except ValueError:
            continue
        for route in routes if isinstance(routes, list) else []:
            if not isinstance(route, dict):
                continue
            dev = str(route.get("dev") or "").strip()
            dst = str(route.get("dst") or "").strip()
            if not dev or dev == "lo" or not dst or dst == "default":
                continue
            if "/" not in dst:
                dst += "/32" if flag == "-4" else "/128"
            try:
                network = str(ipaddress.ip_network(dst, strict=False))
            except ValueError:
                continue
            add_address(dev, network)
    return items


def suricata_alerts(limit: int = 100) -> list[dict]:
    limit = max(1, min(limit, 500))
    raw_events = _eve_tail_events(limit, event_type="alert", skip_stats=True)
    events = [
        record
        for record in (surmod.eve_alert_record(event) for event in raw_events)
        if record is not None
    ]
    return surmod.resolve_alert_interfaces(events, _eve_interfaces())


def suricata_eve(limit: int = 300, event_type: str = "") -> list[dict]:
    limit = max(1, min(limit, 500))
    wanted = str(event_type or "").strip().lower()
    if wanted and not re.fullmatch(r"[a-z0-9_]{1,32}", wanted):
        raise HelperError(f"Ungueltiger EVE-Event-Typ {event_type!r}")
    skip_stats = wanted != "stats"
    if wanted == "stats":
        limit = min(limit, 50)
    raw_events = _eve_tail_events(limit, event_type=wanted, skip_stats=skip_stats)
    events = [surmod.format_eve_event(event) for event in raw_events]
    return surmod.resolve_alert_interfaces(events, _eve_interfaces())


def suricata_update() -> dict:
    update_cmd = ["suricata-update"]
    if SURICATA_DISABLE_CONF.exists():
        update_cmd += ["--disable-conf", str(SURICATA_DISABLE_CONF)]
    if SURICATA_DROP_CONF.exists():
        update_cmd += ["--drop-conf", str(SURICATA_DROP_CONF)]
    proc = run(update_cmd, timeout=1200)
    if proc.returncode != 0:
        return {"ok": False, "error": (proc.stderr or proc.stdout).strip()[-2000:]}
    try:
        if SURICATA_RULES.exists():
            os.chmod(SURICATA_RULES, 0o640)
    except OSError:
        pass
    reload_proc = run(["suricatasc", "-c", "reload-rules"], timeout=300)
    if reload_proc.returncode != 0:
        run(["systemctl", "reload", "suricata"], timeout=120)
    return {"ok": True, "output": proc.stdout.strip()[-2000:]}


def suricata_base_search(query: str, limit: str = "50") -> dict:
    try:
        count = max(1, min(int(limit), 200))
    except (TypeError, ValueError):
        count = 50
    return {"ok": True, "results": surmod.search_base_rules(query, count)}


def suricata_base_lookup() -> dict:
    try:
        state = _load_suricata_state()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    rules = surmod.lookup_base_rules(
        [int(entry["sid"]) for entry in state.get("disabled_sids") or []]
    )
    return {"ok": True, "rules": {str(sid): rule for sid, rule in rules.items()}}


def suricata_categories() -> dict:
    if not SURICATA_RULES.exists():
        return {"ok": True, "categories": [], "base_rules": 0}
    try:
        data = SURICATA_RULES.read_bytes()
    except OSError as exc:
        return {"ok": False, "error": f"Basissatz nicht lesbar: {exc}"}
    categories = surmod.list_base_categories(data)
    return {
        "ok": True,
        "categories": categories,
        "base_rules": sum(int(item.get("count", 0)) for item in categories),
    }


def _snapshot_suricata_files() -> dict[Path, tuple[bytes, int, int, int] | None]:
    files = [
        SURICATA_YAML,
        SURICATA_CUSTOM_RULES,
        SURICATA_DISABLE_CONF,
        SURICATA_DROP_CONF,
        SURICATA_OVERRIDE,
        SURICATA_UNIT,
    ]
    snap: dict[Path, tuple[bytes, int, int, int] | None] = {}
    for path in files:
        if path.exists():
            st = path.stat()
            snap[path] = (path.read_bytes(), st.st_mode & 0o777, st.st_uid, st.st_gid)
        else:
            snap[path] = None
    return snap


def _restore_suricata_snapshot(snap: dict) -> None:
    for path, data in snap.items():
        if data is None:
            path.unlink(missing_ok=True)
            continue
        raw, mode, uid, gid = data
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".restore.tmp")
        tmp.write_bytes(raw)
        os.chmod(tmp, mode)
        try:
            shutil.chown(tmp, uid, gid)
        except (OSError, LookupError):
            pass
        os.replace(tmp, path)


def _suricata_ready_timeout(raw: object = None) -> int:
    """Seconds to wait for Suricata rule loading (slow CPUs need much longer)."""
    if raw is None:
        raw = os.environ.get("SCUTARIUS_SURICATA_READY_TIMEOUT", "")
    try:
        value = int(str(raw).strip()) if str(raw).strip() else 300
    except (TypeError, ValueError):
        value = 300
    return max(30, min(value, 1800))


def _suricata_log_tail(max_bytes: int = 400000) -> str:
    path = Path("/var/log/suricata/suricata.log")
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - max_bytes))
            return handle.read().decode("utf-8", "replace")
    except OSError:
        return ""


def _wait_suricata_ready(timeout: int | None = None) -> bool:
    """Wait until Suricata (new MainPID) logged 'Engine started.'."""
    wait_timeout = _suricata_ready_timeout() if timeout is None else max(1, int(timeout))
    deadline = time.time() + wait_timeout
    while time.time() < deadline:
        active = service_state("suricata") == "active"
        proc = run(
            ["systemctl", "show", "-p", "MainPID", "--value", "suricata"], timeout=10
        )
        pid = proc.stdout.strip()
        if active and pid and pid != "0":
            marker = f"[{pid} - Suricata-Main]"
            text = _suricata_log_tail()
            pos = text.rfind(marker)
            if pos >= 0 and "Engine started." in text[pos:]:
                return True
        elif not active and pid in ("", "0"):
            return False
        time.sleep(0.5)
    return False


def _restart_suricata_ready(timeout: int | None = None) -> tuple[bool, str]:
    wait_timeout = _suricata_ready_timeout(timeout)
    run(["systemctl", "reset-failed", "suricata"], timeout=15)
    proc = run(["systemctl", "restart", "suricata"], timeout=120)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()[-1200:]
        return False, detail or "systemctl restart suricata fehlgeschlagen"
    if not _wait_suricata_ready(wait_timeout):
        journal = run(
            ["journalctl", "-u", "suricata", "-n", "15", "--no-pager", "-o", "cat"],
            timeout=15,
        ).stdout.strip()
        log_tail = "\n".join(_suricata_log_tail().splitlines()[-8:])
        return (
            False,
            f"Suricata nicht bereit nach {wait_timeout}s: "
            + ((log_tail or journal).strip()[-1500:]),
        )
    return True, ""


def _atomic_copy_file(src: Path, dst: Path, mode: int = 0o644) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(dst.parent), prefix=f".{dst.name}.", suffix=".tmp"
    )
    os.close(fd)
    try:
        shutil.copyfile(src, tmp_name)
        os.chmod(tmp_name, mode)
        try:
            shutil.chown(tmp_name, 0, 0)
        except (OSError, LookupError):
            pass
        os.replace(tmp_name, dst)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def _generate_suricata_base(
    candidate_dir: Path,
    disable_text: str,
    drop_text: str,
    new_disabled: set[int],
    new_drop_categories: set[str],
) -> tuple[Path | None, Path | None, str]:
    try:
        cand_conf = candidate_dir / "disable.conf"
        cand_drop = candidate_dir / "drop.conf"
        write_file(cand_conf, disable_text, 0o600)
        write_file(cand_drop, drop_text, 0o600)
        out_dir = candidate_dir / "out"
        out_dir.mkdir(mode=0o700)
        proc = run(
            [
                "suricata-update",
                "--offline",
                "--disable-conf",
                str(cand_conf),
                "--drop-conf",
                str(cand_drop),
                "--no-test",
                "--no-reload",
                "-o",
                str(out_dir),
            ],
            timeout=300,
        )
        if proc.returncode != 0:
            lines = [
                line.strip()
                for line in (proc.stderr or proc.stdout).splitlines()
                if line.strip()
            ]
            return None, None, "suricata-update (offline): " + " | ".join(lines[-5:])[:1500]
        cand_rules = out_dir / "suricata.rules"
        if not cand_rules.exists() or cand_rules.stat().st_size < 1_000_000:
            return None, None, "suricata-update erzeugte keine gueltige Regeldatei"
        active_sids = surmod.active_rule_sids(cand_rules.read_bytes())
        still_active = sorted(active_sids & new_disabled)
        if still_active:
            return (
                None,
                None,
                "SID(s) konnten nicht deaktiviert werden: "
                + ", ".join(str(sid) for sid in still_active),
            )
        still_alert = surmod.categories_still_alert(
            cand_rules.read_bytes(), new_drop_categories
        )
        if still_alert:
            return (
                None,
                None,
                "Drop-Kategorien konnten nicht umgestellt werden: "
                + ", ".join(still_alert[:10]),
            )
        cand_classification = out_dir / "classification.config"
        return (
            cand_rules,
            cand_classification if cand_classification.exists() else None,
            "",
        )
    except OSError as exc:
        return None, None, f"Basissatz-Neuerzeugung fehlgeschlagen: {exc}"


def _suricata_home_networks(cfg: dict, network_state: dict | None) -> list[str]:
    oc_state = _load_ocserv_state()
    return surmod.collect_home_networks(
        network_state,
        cfg=cfg,
        wireguard_state=_load_wireguard_state(cfg),
        openconnect_state=oc_state,
        openconnect_groups=_load_groups_state(oc_state),
        openvpn_state=_load_openvpn_settings(),
        ipsec_state=_load_ipsec_state(),
    )


def _validate_suricata_yaml_text(
    yaml_text: str, rules_path: Path | None = None
) -> str:
    """Validate a candidate suricata.yaml; return '' or a short error detail."""
    candidate = Path(f"/run/scutarius-suricata-yaml-{secrets.token_hex(4)}.yaml")
    try:
        write_file(candidate, yaml_text, 0o600)
        cmd = [surmod.SURICATA_BIN, "-T", "-c", str(candidate)]
        if rules_path is not None:
            cmd += ["-S", str(rules_path)]
        check = run(cmd, timeout=120)
    except (HelperError, OSError) as exc:
        return str(exc)
    finally:
        candidate.unlink(missing_ok=True)
    if check.returncode == 0:
        return ""
    lines = [
        line.strip()
        for line in (check.stderr or check.stdout).splitlines()
        if line.strip()
    ]
    errors = [
        line for line in lines if line.startswith(("E:", "W:")) or "Error" in line
    ]
    return " | ".join((errors or lines)[-4:])[:1500]


def _suricata_syslog_bpf_filter() -> str:
    """Return the Suricata capture filter excluding remote syslog targets."""
    try:
        return monmod.syslog_bpf_filter(_load_monitoring_state())
    except HelperError:
        return ""


def _suricata_ids_active() -> bool:
    """Return True when Suricata is active in AF_PACKET IDS mode."""
    try:
        if service_state("suricata") != "active":
            return False
        override = (
            SURICATA_OVERRIDE.read_text(encoding="utf-8")
            if SURICATA_OVERRIDE.exists()
            else ""
        )
    except OSError:
        return False
    return "--af-packet" in override


def _sync_suricata_home_net(
    network_state: dict | None = None,
    cfg: dict | None = None,
    ready_timeout: object = None,
) -> dict:
    """Update HOME_NET in suricata.yaml from current interface/VPN state."""
    if not SURICATA_YAML.exists():
        return {"ok": False, "error": f"{SURICATA_YAML} fehlt"}
    if not Path(surmod.SURICATA_BIN).exists() and not shutil.which("suricata"):
        return {"ok": False, "error": "Suricata ist nicht installiert"}
    try:
        cfg_now = cfg or config()
        state = network_state if network_state is not None else _load_network_state()
        networks = _suricata_home_networks(cfg_now, state)
        capture_interfaces = surmod.live_capture_interfaces()
        yaml_old = SURICATA_YAML.read_text(encoding="utf-8")
    except (OSError, HelperError) as exc:
        return {"ok": False, "error": f"HOME_NET: {exc}"}
    if not networks:
        return {"ok": False, "error": "HOME_NET: keine internen Netze ermittelbar"}
    yaml_new = surmod.update_home_net(yaml_old, networks)
    yaml_new = surmod.update_af_packet(
        yaml_new, capture_interfaces, _suricata_syslog_bpf_filter()
    )
    result = {
        "ok": True,
        "changed": yaml_new != yaml_old,
        "restarted": False,
        "home_net": networks,
        "capture_interfaces": capture_interfaces,
    }
    if yaml_new == yaml_old:
        return result
    detail = _validate_suricata_yaml_text(yaml_new)
    if detail:
        return {"ok": False, "error": "HOME_NET-Pruefung: " + detail}
    try:
        write_file(SURICATA_YAML, yaml_new, 0o644)
    except OSError as exc:
        return {"ok": False, "error": f"HOME_NET schreiben: {exc}"}
    ready, restart_detail = _restart_suricata_ready(ready_timeout)
    if not ready:
        try:
            write_file(SURICATA_YAML, yaml_old, 0o644)
            _restart_suricata_ready(ready_timeout)
        except Exception as exc:  # noqa: BLE001
            _log_net(f"SURICATA HOME_NET rollback failed: {exc}")
        return {
            "ok": False,
            "error": f"Suricata nach HOME_NET-Update nicht bereit: {restart_detail}",
        }
    result["restarted"] = True
    _log_net(f"SURICATA HOME_NET updated: {','.join(networks)}")
    return result


def suricata_apply(ready_timeout: object = None) -> dict:
    wait_timeout = _suricata_ready_timeout(ready_timeout)
    if not shutil.which("suricata"):
        return {"ok": False, "error": "Suricata ist nicht installiert"}
    try:
        state = _load_suricata_state()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    if not SURICATA_YAML.exists():
        return {"ok": False, "error": f"{SURICATA_YAML} fehlt"}
    try:
        old_override = (
            SURICATA_OVERRIDE.read_text(encoding="utf-8")
            if SURICATA_OVERRIDE.exists()
            else ""
        )
    except OSError as exc:
        return {"ok": False, "error": f"Suricata-Override nicht lesbar: {exc}"}
    old_mode = "ids" if "--af-packet" in old_override else "ips"

    base_bytes = b""
    try:
        if SURICATA_RULES.exists():
            base_bytes = SURICATA_RULES.read_bytes()
    except OSError as exc:
        return {"ok": False, "error": f"Suricata-Basissatz nicht lesbar: {exc}"}
    collisions = surmod.base_sid_collisions(
        base_bytes, [rule["sid"] for rule in state["rules"]]
    )
    if collisions:
        return {
            "ok": False,
            "error": "SID(s) bereits im Basissatz belegt: "
            + ", ".join(str(sid) for sid in collisions),
        }

    custom_text = surmod.render_custom_rules(state)
    disable_text = surmod.render_disable_conf(state)
    try:
        network_state = _load_network_state()
        home_networks = _suricata_home_networks(config(), network_state)
    except HelperError as exc:
        return {"ok": False, "error": f"HOME_NET: {exc}"}
    if not home_networks:
        return {"ok": False, "error": "HOME_NET: keine internen Netze ermittelbar"}
    try:
        capture_interfaces = surmod.live_capture_interfaces()
        yaml_old = SURICATA_YAML.read_text(encoding="utf-8")
        yaml_new = surmod.update_home_net(yaml_old, home_networks)
        yaml_new = surmod.update_af_packet(
            yaml_new, capture_interfaces, _suricata_syslog_bpf_filter()
        )
        yaml_new = surmod.ensure_custom_rule_file(yaml_new)
        override_new = surmod.render_systemd_override(
            state["mode"], state["ids_interface"]
        )
        unit_new = surmod.render_systemd_unit(
            state["mode"], state["ids_interface"]
        )
    except (OSError, surmod.SuricataError) as exc:
        return {"ok": False, "error": str(exc)}

    SURICATA_CANDIDATE_RULES.parent.mkdir(parents=True, exist_ok=True)
    try:
        write_file(SURICATA_CANDIDATE_RULES, custom_text, 0o644)
        detail = _validate_suricata_yaml_text(
            yaml_new, rules_path=SURICATA_CANDIDATE_RULES
        )
        if detail:
            return {"ok": False, "error": "Suricata-Regelpruefung: " + detail}
    finally:
        SURICATA_CANDIDATE_RULES.unlink(missing_ok=True)

    try:
        disable_old = (
            SURICATA_DISABLE_CONF.read_text(encoding="utf-8")
            if SURICATA_DISABLE_CONF.exists()
            else ""
        )
        drop_old = (
            SURICATA_DROP_CONF.read_text(encoding="utf-8")
            if SURICATA_DROP_CONF.exists()
            else ""
        )
    except OSError as exc:
        return {"ok": False, "error": f"disable.conf/drop.conf nicht lesbar: {exc}"}
    old_disabled = surmod.parse_disable_sids(disable_old)
    new_disabled = {int(entry["sid"]) for entry in state["disabled_sids"]}
    active_in_base = surmod.active_rule_sids(base_bytes) if new_disabled and base_bytes else set()
    drop_text = surmod.render_drop_conf(state)
    new_drop = set(state.get("drop_categories") or [])
    old_drop = surmod.parse_drop_conf_categories(drop_old)
    drop_still_alert = bool(
        base_bytes and surmod.categories_still_alert(base_bytes, new_drop)
    )
    need_base_regen = (
        old_disabled != new_disabled
        or bool(active_in_base & new_disabled)
        or old_drop != new_drop
        or drop_still_alert
    )

    candidate_dir: Path | None = None
    cand_rules: Path | None = None
    cand_classification: Path | None = None
    if need_base_regen:
        try:
            candidate_dir = Path(
                tempfile.mkdtemp(prefix="scutarius-suricata-", dir="/run")
            )
            os.chmod(candidate_dir, 0o700)
        except OSError as exc:
            return {"ok": False, "error": f"Kandidatenverzeichnis nicht anlegbar: {exc}"}
        cand_rules, cand_classification, error = _generate_suricata_base(
            candidate_dir, disable_text, drop_text, new_disabled, new_drop
        )
        if error:
            shutil.rmtree(candidate_dir, ignore_errors=True)
            return {"ok": False, "error": error}

    snap = _snapshot_suricata_files()
    backup_dir = BACKUP_ROOT / f"suricata-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(4)}"
    try:
        backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        for path, data in snap.items():
            if data is not None:
                (backup_dir / path.name).write_bytes(data[0])
    except OSError as exc:
        if candidate_dir is not None:
            shutil.rmtree(candidate_dir, ignore_errors=True)
        return {"ok": False, "error": f"Suricata-Backup fehlgeschlagen: {exc}"}

    prev_rules_temp = BACKUP_ROOT / ".suricata-rules-prev"
    prev_class_temp = BACKUP_ROOT / ".suricata-classification-prev"
    base_replaced = False

    def rollback(detail: str) -> dict:
        _restore_suricata_snapshot(snap)
        if base_replaced:
            try:
                if prev_rules_temp.exists():
                    _atomic_copy_file(prev_rules_temp, SURICATA_RULES, 0o644)
                if prev_class_temp.exists():
                    _atomic_copy_file(
                        prev_class_temp,
                        SURICATA_RULES.parent / "classification.config",
                        0o644,
                    )
            except OSError as exc:
                _log_net(f"SURICATA base rollback failed: {exc}")
        for temp in (prev_rules_temp, prev_class_temp):
            temp.unlink(missing_ok=True)
        if candidate_dir is not None:
            shutil.rmtree(candidate_dir, ignore_errors=True)
        run(["systemctl", "daemon-reload"], timeout=30)
        try:
            if old_mode == "ips":
                _restart_suricata_ready(wait_timeout)
                apply_firewall(suricata_mode="ips")
            else:
                apply_firewall(suricata_mode="ids")
                _restart_suricata_ready(wait_timeout)
        except Exception as exc:  # noqa: BLE001
            _log_net(f"SURICATA rollback failed: {exc}")
        _log_net(f"SURICATA apply failed: {detail}")
        return {"ok": False, "error": detail}

    try:
        if need_base_regen and cand_rules is not None:
            BACKUP_ROOT.mkdir(parents=True, exist_ok=True)
            classification_live = SURICATA_RULES.parent / "classification.config"
            if SURICATA_RULES.exists():
                shutil.copy2(SURICATA_RULES, prev_rules_temp)
            if classification_live.exists():
                shutil.copy2(classification_live, prev_class_temp)
            _atomic_copy_file(cand_rules, SURICATA_RULES, 0o644)
            if cand_classification is not None:
                _atomic_copy_file(cand_classification, classification_live, 0o644)
            base_replaced = True
        write_file(SURICATA_DISABLE_CONF, disable_text, 0o644)
        write_file(SURICATA_DROP_CONF, drop_text, 0o644)
        if yaml_new != yaml_old:
            write_file(SURICATA_YAML, yaml_new, 0o644)
        write_file(SURICATA_CUSTOM_RULES, custom_text, 0o644)
        write_file(SURICATA_OVERRIDE, override_new, 0o644)
        write_file(SURICATA_UNIT, unit_new, 0o644)
        run(["systemctl", "daemon-reload"], timeout=30)
        run(["systemctl", "enable", "suricata"], timeout=30)
        if state["mode"] == "ips":
            # Listener must be on NFQUEUE 0 before nftables queues packets.
            ready, detail = _restart_suricata_ready(wait_timeout)
            if not ready:
                raise HelperError(detail)
            fw = apply_firewall(suricata_mode="ips")
            if not fw.get("ok"):
                raise HelperError("Firewall: " + str(fw.get("error")))
        else:
            # Remove NFQUEUE chain first, then capture via AF_PACKET.
            fw = apply_firewall(suricata_mode="ids")
            if not fw.get("ok"):
                raise HelperError("Firewall: " + str(fw.get("error")))
            ready, detail = _restart_suricata_ready(wait_timeout)
            if not ready:
                raise HelperError(detail)
        for temp in (prev_rules_temp, prev_class_temp):
            temp.unlink(missing_ok=True)
        return {
            "ok": True,
            "mode": state["mode"],
            "ids_interface": state["ids_interface"],
            "custom_rules": len(state["rules"]),
            "enabled_rules": sum(
                1 for rule in state["rules"] if rule.get("enabled", True)
            ),
            "disabled_sids": len(state["disabled_sids"]),
            "drop_categories": len(state.get("drop_categories") or []),
            "home_net": home_networks,
            "capture_interfaces": capture_interfaces,
            "syslog_bpf_filter": surmod.parse_af_packet_bpf_filter(yaml_new),
            "base_rules_regenerated": need_base_regen,
            "service": service_state("suricata"),
        }
    except Exception as exc:  # noqa: BLE001
        return rollback(str(exc))
    finally:
        if candidate_dir is not None:
            shutil.rmtree(candidate_dir, ignore_errors=True)


# --------------------------------------------------------------------------
# interfaces / zones / netplan apply + rollback
# --------------------------------------------------------------------------
def _chown_scutarius(path: Path) -> None:
    try:
        shutil.chown(path, "scutarius", "scutarius")
    except (OSError, LookupError):
        pass


def _log_net(message: str) -> None:
    _append_log_line(Path("/var/log/scutarius/net.log"), message)


def _write_network_state(state: dict) -> None:
    write_file(INTERFACES_FILE, json.dumps(state, indent=2, ensure_ascii=False) + "\n", 0o600)
    _chown_scutarius(INTERFACES_FILE)


def _write_applied(state: dict) -> None:
    write_file(APPLIED_FILE, json.dumps(state, indent=2, ensure_ascii=False) + "\n", 0o600)


def _read_pending() -> dict | None:
    data = read_json(PENDING_FILE, None)
    if not isinstance(data, dict):
        return None
    data["expired"] = int(data.get("expires", 0)) < int(time.time())
    return data


def _write_pending(data: dict) -> None:
    write_file(PENDING_FILE, json.dumps(data, indent=2, ensure_ascii=False) + "\n", 0o640)
    _chown_scutarius(PENDING_FILE)


def _clear_pending() -> None:
    if PENDING_FILE.exists():
        PENDING_FILE.unlink()


def _cancel_timer(pending: dict) -> None:
    unit = pending.get("unit") or ""
    if not unit:
        return
    for suffix in (".timer", ".service"):
        run(["systemctl", "stop", unit + suffix], timeout=20)
        run(["systemctl", "reset-failed", unit + suffix], timeout=10)


def _restart_scutarius_detached(suffix: str, delay: int = 3) -> bool:
    # Use a transient service with "sleep" instead of systemd-run --on-active:
    # systemd timers default to AccuracySec=1min, so a 3s timer can fire up to
    # a minute late. The service below starts immediately and survives the
    # scutarius restart (it runs outside the scutarius cgroup).
    proc = run(
        [
            "systemd-run",
            "--unit", f"scutarius-restart-{suffix}",
            "--collect",
            "/bin/bash", "-c", f"sleep {int(delay)}; /bin/systemctl restart scutarius",
        ],
        timeout=20,
    )
    if proc.returncode != 0:
        _log_net(f"WARN restart scutarius konnte nicht geplant werden: {proc.stderr.strip()}")
        return False
    return True


def _netplan_other_files() -> list[Path]:
    return [p for p in NETPLAN_DIR.glob("*.yaml") if p.name != "60-scutarius.yaml"]


_IFNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,14}$")


def _raw_virtual_names(data: object) -> set[str]:
    names: set[str] = set()
    if not isinstance(data, dict):
        return names
    for item in data.get("interfaces") or []:
        if not isinstance(item, dict):
            continue
        if item.get("kind") not in ("vlan", "bridge", "bond", "vxlan"):
            continue
        name = str(item.get("name") or "").strip().lower()
        if _IFNAME_RE.fullmatch(name) and name != "lo":
            names.add(name)
    return names


def _delete_stale_links(names: set[str]) -> None:
    for name in sorted(names):
        if not _IFNAME_RE.fullmatch(name) or name == "lo":
            continue
        if Path(f"/sys/class/net/{name}").exists():
            proc = run(["ip", "link", "del", "dev", name], timeout=15)
            if proc.returncode != 0:
                _log_net(
                    f"WARN konnte verwaistes Interface {name} nicht loeschen: "
                    f"{proc.stderr.strip() or proc.stdout.strip()}"
                )


def _validate_keepalived_text(text: str) -> None:
    if not shutil.which("keepalived"):
        raise HelperError("keepalived ist nicht installiert")
    test_path = Path(f"/run/scutarius-keepalived-test-{secrets.token_hex(4)}.conf")
    try:
        write_file(test_path, text, 0o600)
        proc = run(["keepalived", "-t", "-f", str(test_path)], timeout=30)
        if proc.returncode != 0:
            message = proc.stderr.strip() or proc.stdout.strip()
            raise HelperError("keepalived -t: " + message[:1500])
    finally:
        test_path.unlink(missing_ok=True)


def _validate_l2_script_syntax(text: str) -> None:
    test_path = Path(f"/run/scutarius-l2-test-{secrets.token_hex(4)}.sh")
    try:
        write_file(test_path, text, 0o700)
        proc = run(["bash", "-n", str(test_path)], timeout=20)
        if proc.returncode != 0:
            raise HelperError(
                "L2-Skript Syntaxfehler: " + (proc.stderr.strip() or proc.stdout.strip())[:1000]
            )
    finally:
        test_path.unlink(missing_ok=True)


def _check_rstp_requirements(state: dict) -> None:
    needs_rstp = any(
        item.get("kind") == "bridge" and item.get("stp_mode") == "rstp"
        for item in (state.get("interfaces") or [])
    )
    if not needs_rstp:
        return
    if not shutil.which("mstpd") or not shutil.which("mstpctl"):
        raise HelperError("RSTP benoetigt das Paket mstpd (mstpd/mstpctl fehlen)")
    if not (Path("/usr/sbin/bridge-stp").exists() or shutil.which("bridge-stp")):
        raise HelperError("RSTP benoetigt den bridge-stp-Helfer aus dem Paket mstpd")


def _apply_os_hostname(hostname: str, fqdn: str = "") -> None:
    proc = run(["hostnamectl", "set-hostname", hostname], timeout=20)
    if proc.returncode != 0:
        write_file(Path("/etc/hostname"), hostname + "\n", 0o644)
        run(["hostname", hostname], timeout=10)
    if not fqdn:
        return
    hosts = Path("/etc/hosts")
    try:
        lines = hosts.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    new_line = f"127.0.1.1\t{fqdn}\t{hostname}"
    output: list[str] = []
    replaced = False
    for line in lines:
        if line.strip().startswith("127.0.1.1") and not replaced:
            output.append(new_line)
            replaced = True
        else:
            output.append(line)
    if not replaced:
        output.append(new_line)
    write_file(hosts, "\n".join(output) + "\n", 0o644)


def _backup_network() -> Path:
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup = BACKUP_ROOT / f"net-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(4)}"
    (backup / "netplan").mkdir(parents=True, mode=0o700)
    for path in sorted(NETPLAN_DIR.glob("*")):
        if path.is_file():
            shutil.copy2(path, backup / "netplan" / path.name)
    (backup / "hostname.current").write_text(socket.gethostname() + "\n", encoding="utf-8")
    for src, fname in ((Path("/etc/hostname"), "hostname"), (Path("/etc/hosts"), "hosts")):
        if src.exists():
            shutil.copy2(src, backup / fname)
    for name in ("config.json", "interfaces.applied.json"):
        path = STATE / name
        if path.exists():
            shutil.copy2(path, backup / name)
    if NFT_CONF.exists():
        shutil.copy2(NFT_CONF, backup / "nftables.conf")
    if DNSMASQ_CONF.exists():
        shutil.copy2(DNSMASQ_CONF, backup / "dnsmasq.conf")
    if RADVD_CONF.exists():
        shutil.copy2(RADVD_CONF, backup / "radvd.conf")
    if KEA_CONF.exists():
        shutil.copy2(KEA_CONF, backup / "kea-dhcp6.conf")
    if NDPPD_CONF.exists():
        shutil.copy2(NDPPD_CONF, backup / "ndppd.conf")
    if NDPPD_UNIT.exists():
        shutil.copy2(NDPPD_UNIT, backup / "scutarius-ndppd.service")
    for src, fname in (
        (KEEPALIVED_CONF, "keepalived.conf"),
        (MSTP_CONF, "bridge-stp.conf"),
        (L2_SCRIPT, "scutarius-l2-apply"),
        (L2_UNIT, "scutarius-l2.service"),
    ):
        if src.exists():
            shutil.copy2(src, backup / fname)
    for unit, fname in (
        ("dnsmasq", "dnsmasq.enabled"),
        ("keepalived", "keepalived.enabled"),
        ("radvd", "radvd.enabled"),
        ("kea-dhcp6-server", "kea.enabled"),
        (NDPPD_UNIT_NAME, "ndppd.enabled"),
        (L2_UNIT_NAME, "l2.enabled"),
    ):
        enabled = run(["systemctl", "is-enabled", unit], timeout=15).stdout.strip() or "disabled"
        (backup / fname).write_text(enabled + "\n", encoding="utf-8")
    return backup


def _restore_files(backup: Path) -> None:
    for path in NETPLAN_DIR.glob("*.yaml"):
        path.unlink(missing_ok=True)
    for path in (backup / "netplan").glob("*"):
        if path.is_file():
            shutil.copy2(path, NETPLAN_DIR / path.name)

    applied_src = backup / "interfaces.applied.json"
    if applied_src.exists():
        shutil.copy2(applied_src, APPLIED_FILE)
        os.chmod(APPLIED_FILE, 0o600)
        shutil.copy2(applied_src, INTERFACES_FILE)
        os.chmod(INTERFACES_FILE, 0o600)
        _chown_scutarius(INTERFACES_FILE)
    else:
        for path in (APPLIED_FILE, INTERFACES_FILE):
            path.unlink(missing_ok=True)

    config_src = backup / "config.json"
    if config_src.exists():
        shutil.copy2(config_src, CONFIG_FILE)
        os.chmod(CONFIG_FILE, 0o600)
        _chown_scutarius(CONFIG_FILE)

    for dest, fname in ((Path("/etc/hostname"), "hostname"), (Path("/etc/hosts"), "hosts")):
        src = backup / fname
        if src.exists():
            shutil.copy2(src, dest)
            os.chmod(dest, 0o644)
    old_host_file = backup / "hostname.current"
    if old_host_file.exists():
        old_host = old_host_file.read_text(encoding="utf-8").strip()
        if old_host and old_host != socket.gethostname():
            _apply_os_hostname(old_host)

    nft_src = backup / "nftables.conf"
    if nft_src.exists():
        shutil.copy2(nft_src, NFT_CONF)

    dns_src = backup / "dnsmasq.conf"
    if dns_src.exists():
        DNSMASQ_CONF.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(dns_src, DNSMASQ_CONF)
    else:
        DNSMASQ_CONF.unlink(missing_ok=True)

    for dest, fname, mode in (
        (RADVD_CONF, "radvd.conf", 0o644),
        (KEA_CONF, "kea-dhcp6.conf", 0o644),
        (NDPPD_CONF, "ndppd.conf", 0o644),
        (NDPPD_UNIT, "scutarius-ndppd.service", 0o644),
    ):
        src = backup / fname
        if src.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            os.chmod(dest, mode)
        else:
            dest.unlink(missing_ok=True)

    for dest, fname, mode in (
        (KEEPALIVED_CONF, "keepalived.conf", 0o600),
        (MSTP_CONF, "bridge-stp.conf", 0o644),
        (L2_SCRIPT, "scutarius-l2-apply", 0o755),
        (L2_UNIT, "scutarius-l2.service", 0o644),
    ):
        src = backup / fname
        if src.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            os.chmod(dest, mode)
        else:
            dest.unlink(missing_ok=True)


def _restore_network(backup: Path) -> None:
    _log_net(f"ROLLBACK start backup={backup}")
    current_virtuals = _raw_virtual_names(read_json(INTERFACES_FILE, None))
    _restore_files(backup)
    restored_virtuals = _raw_virtual_names(read_json(INTERFACES_FILE, None))
    _delete_stale_links(current_virtuals - restored_virtuals)
    run(["systemctl", "daemon-reload"], timeout=30)

    generate = run(["netplan", "generate"], timeout=60)
    if generate.returncode != 0:
        _log_net(f"ROLLBACK netplan generate: {generate.stderr.strip()}")
    apply = run(["netplan", "apply"], timeout=90)
    if apply.returncode != 0:
        _log_net(f"ROLLBACK netplan apply: {apply.stderr.strip() or apply.stdout.strip()}")

    enabled_file = backup / "l2.enabled"
    l2_enabled = enabled_file.read_text(encoding="utf-8").strip() if enabled_file.exists() else "disabled"
    if L2_SCRIPT.exists() and L2_UNIT.exists():
        l2 = run(["systemctl", "restart", L2_UNIT_NAME], timeout=200)
        if l2.returncode != 0:
            journal = run(
                ["journalctl", "-u", L2_UNIT_NAME, "-n", "25", "--no-pager"],
                timeout=15,
            ).stdout
            _log_net("ROLLBACK l2: " + (journal.strip()[-1000:] or l2.stderr.strip()))
    if L2_UNIT.exists() and l2_enabled.startswith("enabled"):
        run(["systemctl", "enable", L2_UNIT_NAME], timeout=30)
    else:
        run(["systemctl", "disable", L2_UNIT_NAME], timeout=30)

    state = None
    raw = read_json(INTERFACES_FILE, None)
    if isinstance(raw, dict) and raw.get("adopted"):
        try:
            inv = ifaces.inventory()
        except Exception:  # noqa: BLE001
            inv = None
        try:
            state = ifaces.normalize_state(raw, inv)
        except ifaces.InterfaceError as exc:
            _log_net(f"ROLLBACK state invalid: {exc}")
    try:
        result = apply_firewall(state)
        if not result.get("ok", True):
            _log_net(f"ROLLBACK firewall: {result.get('error')}")
    except HelperError as exc:
        _log_net(f"ROLLBACK firewall exception: {exc}")

    if state is not None:
        try:
            home = _sync_suricata_home_net(network_state=state)
            if not home.get("ok"):
                _log_net(f"ROLLBACK HOME_NET: {home.get('error')}")
        except Exception as exc:  # noqa: BLE001
            _log_net(f"ROLLBACK HOME_NET exception: {exc}")

    ka_enabled_file = backup / "keepalived.enabled"
    ka_enabled = (
        ka_enabled_file.read_text(encoding="utf-8").strip()
        if ka_enabled_file.exists()
        else "disabled"
    )
    if KEEPALIVED_CONF.exists() and ka_enabled.startswith("enabled"):
        run(["systemctl", "enable", "keepalived"], timeout=30)
        run(["systemctl", "restart", "keepalived"], timeout=60)
    else:
        run(["systemctl", "disable", "--now", "keepalived"], timeout=60)

    enabled_file = backup / "dnsmasq.enabled"
    enabled = enabled_file.read_text(encoding="utf-8").strip() if enabled_file.exists() else "disabled"
    if (backup / "dnsmasq.conf").exists() and enabled.startswith("enabled"):
        run(["systemctl", "enable", "dnsmasq"], timeout=30)
        run(["systemctl", "restart", "dnsmasq"], timeout=60)
    else:
        run(["systemctl", "disable", "--now", "dnsmasq"], timeout=60)

    for unit, fname, conf in (
        ("radvd", "radvd.enabled", RADVD_CONF),
        ("kea-dhcp6-server", "kea.enabled", KEA_CONF),
        (NDPPD_UNIT_NAME, "ndppd.enabled", NDPPD_CONF),
    ):
        flag = backup / fname
        unit_enabled = flag.read_text(encoding="utf-8").strip() if flag.exists() else "disabled"
        if conf.exists() and unit_enabled.startswith("enabled"):
            run(["systemctl", "enable", unit], timeout=30)
            run(["systemctl", "restart", unit], timeout=60)
        else:
            run(["systemctl", "disable", "--now", unit], timeout=60)

    _restart_scutarius_detached(f"restore-{secrets.token_hex(3)}", 1)
    _log_net("ROLLBACK done")


def _dnsmasq_test(text: str) -> None:
    write_file(DNSMASQ_TEST, text, 0o600)
    proc = run(["dnsmasq", "--test", "-C", str(DNSMASQ_TEST)], timeout=30)
    if proc.returncode != 0:
        raise HelperError(
            "dnsmasq --test: " + (proc.stderr.strip() or proc.stdout.strip())
        )


def _radvd_test(text: str) -> None:
    candidate = Path("/run/scutarius-radvd-test.conf")
    write_file(candidate, text, 0o600)
    proc = run(["radvd", "-c", "-C", str(candidate)], timeout=30)
    if proc.returncode != 0:
        raise HelperError(
            "radvd configtest: " + (proc.stderr.strip() or proc.stdout.strip())[-800:]
        )


def _kea_test(text: str) -> None:
    candidate = Path("/etc/kea/.scutarius-dhcp6-test.json")
    write_file(candidate, text, 0o640)
    try:
        shutil.chown(candidate, "_kea", "_kea")
    except (OSError, LookupError):
        pass
    try:
        proc = run(["runuser", "-u", "_kea", "--", "kea-dhcp6", "-t", str(candidate)], timeout=30)
    finally:
        candidate.unlink(missing_ok=True)
    if proc.returncode != 0:
        raise HelperError(
            "kea-dhcp6 -t: " + ((proc.stderr or "") + (proc.stdout or "")).strip()[-1200:]
        )


def _check_ndppd_requirements() -> None:
    if not (shutil.which("ndppd") or Path("/usr/sbin/ndppd").exists()):
        raise HelperError("NDP-Proxy benoetigt das Paket ndppd")


def _ndppd_test(text: str) -> None:
    _check_ndppd_requirements()
    candidate = Path("/run/scutarius-ndppd-test.conf")
    write_file(candidate, text, 0o600)
    binary = shutil.which("ndppd") or "/usr/sbin/ndppd"
    proc = run(["timeout", "1", binary, "-c", str(candidate)], timeout=5)
    if proc.returncode not in (0, 124):
        raise HelperError(
            "ndppd configtest: " + (proc.stderr.strip() or proc.stdout.strip())[-800:]
        )


def _wait_unit(unit: str, timeout: int = 20) -> bool:
    for _ in range(timeout):
        if service_state(unit) == "active":
            return True
        time.sleep(1)
    return False


def _render_firewall_for(
    state: dict,
    suricata_mode: str | None = None,
    monitoring_state: dict | None = None,
    cfg_override: dict | None = None,
) -> str:
    cfg = config()
    if cfg_override:
        cfg = {**cfg, **cfg_override}
    filter_rules, chains, nat_rules = _firewall_state()
    ocserv_state = _load_ocserv_state()
    groups_state = _load_groups_state(ocserv_state)
    ntp_state = _load_ntp_state()
    address_lists = _load_address_lists()
    blocklists_state = _load_blocklists_state()
    geoip_state = _load_geoip_state()
    if monitoring_state is None:
        monitoring_state = _load_monitoring_state()
    mode = suricata_mode
    if mode is None:
        mode = _load_suricata_state().get("mode", "ips")
    try:
        ipsec_state = _load_ipsec_state()
        ipsec_policy_nets = _ipsec_policy_nets_from_state(ipsec_state)
        ipsec_policy_conns = _ipsec_policy_conns_from_state(ipsec_state)
    except HelperError:
        ipsec_policy_nets = []
        ipsec_policy_conns = []
    try:
        openvpn_settings = _load_openvpn_settings()
        openvpn_s2s = _load_openvpn_s2s()
    except HelperError:
        openvpn_settings, openvpn_s2s = None, None
    return rules.render_firewall(
        cfg,
        [],
        [],
        state,
        filter_rules,
        chains,
        nat_rules,
        ocserv=ocserv_state,
        vpn_groups=groups_state["groups"],
        ntp=ntp_state,
        address_lists=address_lists,
        blocklists=blocklists_state,
        geoip=geoip_state,
        suricata_ips=(mode == "ips"),
        monitoring=monitoring_state,
        ipsec_policy_nets=ipsec_policy_nets,
        ipsec_policy_conns=ipsec_policy_conns,
        openvpn=(
            {"settings": openvpn_settings, "s2s": openvpn_s2s}
            if openvpn_settings is not None and openvpn_s2s is not None
            else None
        ),
        cluster=_load_cluster_state(),
    )


def _dnsmasq_include_vpn() -> bool:
    """Return True when OpenConnect is enabled and dnsmasq should bind vpns*."""
    try:
        raw = read_json(OPENCONNECT_FILE, None)
        if raw is None:
            return False
        settings = ocmod.normalize_settings(raw)
        return bool(settings.get("enabled"))
    except (HelperError, ocmod.OpenConnectError):
        return False


def _apply_resolver_state(state: dict | None = None) -> dict:
    """Disable systemd-resolved and write a static /etc/resolv.conf."""
    state = state if isinstance(state, dict) else ifaces.default_state()
    override = Path(resolvmod.TMPFILES_OVERRIDE)
    try:
        override.parent.mkdir(parents=True, exist_ok=True)
        write_file(override, resolvmod.render_tmpfiles_override(), 0o644)
    except OSError as exc:
        raise HelperError(f"tmpfiles-Override schreiben: {exc}") from exc
    for args in (
        ["stop", "systemd-resolved.socket"],
        ["stop", "systemd-resolved.service"],
        ["disable", "systemd-resolved.service", "systemd-resolved.socket"],
        ["mask", "systemd-resolved.service", "systemd-resolved.socket"],
    ):
        try:
            run(["systemctl", *args], timeout=30)
        except Exception as exc:  # noqa: BLE001
            _log_net(f"RESOLVER systemctl {' '.join(args)}: {exc}")
    target = Path(resolvmod.RESOLV_CONF)
    nameservers = resolvmod.state_nameservers(state)
    try:
        if target.is_symlink() or target.exists():
            target.unlink()
        write_file(target, resolvmod.render_resolv_conf(state), 0o644)
    except OSError as exc:
        raise HelperError(f"/etc/resolv.conf schreiben: {exc}") from exc
    _log_net(f"RESOLVER applied nameservers={', '.join(nameservers)}")
    return {"nameservers": nameservers, "path": str(target)}


def resolver_apply() -> dict:
    state = _load_network_state() or ifaces.default_state()
    try:
        info = _apply_resolver_state(state)
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, **info}


def _apply_network(
    state: dict,
    adopt: bool,
    cfg_updates: dict | None = None,
    initial: bool = False,
) -> dict:
    if _read_pending() is not None:
        return {"ok": False, "error": "Es laeuft noch eine Bestaetigung. Bitte zuerst bestaetigen oder rollback."}

    inv = ifaces.inventory()
    try:
        state = ifaces.normalize_state(state, inv)
    except ifaces.InterfaceError as exc:
        return {"ok": False, "error": str(exc)}
    state["adopted"] = True
    management = state.get("management") or {}
    if not management.get("ip"):
        return {"ok": False, "error": "Keine Management-IP ermittelbar"}

    other = _netplan_other_files()
    if not adopt and other:
        return {
            "ok": False,
            "error": "Weitere Netplan-Dateien vorhanden. Bitte zuerst die Netzwerkuebernahme ausfuehren.",
        }

    try:
        netplan_text = ifaces.render_netplan(state)
        dns_text, dns_active = ifaces.render_dnsmasq(
            state, include_vpn=_dnsmasq_include_vpn()
        )
        radvd_text, radvd_count = ifaces.render_radvd(state)
        kea_text, kea_count = ifaces.render_kea_dhcp6(state)
        ndppd_text, ndppd_count = ifaces.render_ndppd(state)
        firewall_text = _render_firewall_for(state, cfg_override=cfg_updates)
        keepalived_text = ifaces.render_keepalived(
            state, router_id=str((cfg_updates or config()).get("hostname") or "fw01")
        )
        stp_conf_text = ifaces.render_bridge_stp_conf(state)
        l2_text = ifaces.render_l2_script(state)
        _dnsmasq_test(dns_text)
        if radvd_count:
            _radvd_test(radvd_text)
        if kea_count:
            _kea_test(kea_text)
        if ndppd_count:
            _ndppd_test(ndppd_text)
        _validate_l2_script_syntax(l2_text)
        if state.get("vrrp"):
            _validate_keepalived_text(keepalived_text)
        _check_rstp_requirements(state)
    except (ifaces.InterfaceError, rules.RuleError, HelperError) as exc:
        return {"ok": False, "error": str(exc)}

    old_applied_raw = read_json(APPLIED_FILE, None)
    old_virtuals = _raw_virtual_names(old_applied_raw)
    new_virtuals = _raw_virtual_names(state)
    backup = _backup_network()
    unit = ""
    pending = None
    try:
        if cfg_updates:
            cfg = read_json(CONFIG_FILE, {})
            cfg.update(cfg_updates)
            write_file(CONFIG_FILE, json.dumps(cfg, indent=2) + "\n", 0o600)
            _chown_scutarius(CONFIG_FILE)
            if cfg_updates.get("hostname"):
                _apply_os_hostname(
                    str(cfg_updates.get("hostname") or ""),
                    str(cfg_updates.get("fqdn") or ""),
                )
        if adopt:
            # First write the desired state so the GUI can show the pending state.
            _write_network_state(state)
            for path in other:
                path.unlink()

        write_file(NETPLAN_DIR / "60-scutarius.yaml", netplan_text, 0o600)
        unmanaged_network = Path("/etc/systemd/network") / ifaces.UNMANAGED_NETWORK_FILE
        unmanaged_network.parent.mkdir(parents=True, exist_ok=True)
        write_file(unmanaged_network, ifaces.render_unmanaged_network(), 0o644)
        generate = run(["netplan", "generate"], timeout=60)
        if generate.returncode != 0:
            raise HelperError("netplan generate: " + (generate.stderr.strip() or generate.stdout.strip()))

        timeout = int(os.environ.get("SCUTARIUS_NET_TIMEOUT", "120"))
        timeout = max(30, min(timeout, 600))
        token = secrets.token_hex(16)
        expires = 0
        if not initial:
            unit = f"scutarius-netrollback-{token[:8]}"
            expires = int(time.time()) + timeout
            # Immediate transient service that sleeps and then rolls back.
            timer = run(
                [
                    "systemd-run",
                    "--unit", unit,
                    "--collect",
                    "/bin/bash", "-c", f"sleep {int(timeout)}; {NETROLLBACK} {token}",
                ],
                timeout=30,
            )
            if timer.returncode != 0:
                raise HelperError("Rollback-Timer: " + (timer.stderr.strip() or timer.stdout.strip()))

            pending = {
                "token": token,
                "unit": unit,
                "backup": str(backup),
                "expires": expires,
                "timeout": timeout,
                "adopt": adopt,
                "created": int(time.time()),
                "management": management,
            }
            _write_pending(pending)
        _log_net(f"APPLY start adopt={adopt} initial={initial} token={token[:8]} backup={backup}")

        # Phase 2 persistence: bridge-stp helper config, keepalived config,
        # L2 runtime script and boot unit. bridge-stp.conf must exist before
        # netplan apply so the kernel helper sees the RSTP bridge list.
        KEEPALIVED_DIR.mkdir(parents=True, exist_ok=True)
        write_file(KEEPALIVED_CONF, keepalived_text, 0o600)
        write_file(MSTP_CONF, stp_conf_text, 0o644)
        L2_SCRIPT.parent.mkdir(parents=True, exist_ok=True)
        write_file(L2_SCRIPT, l2_text, 0o755)
        L2_UNIT.parent.mkdir(parents=True, exist_ok=True)
        write_file(L2_UNIT, L2_UNIT_TEXT, 0o644)
        NDPPD_UNIT.parent.mkdir(parents=True, exist_ok=True)
        write_file(NDPPD_UNIT, NDPPD_UNIT_TEXT, 0o644)
        run(["systemctl", "daemon-reload"], timeout=30)
        enable_l2 = run(["systemctl", "enable", L2_UNIT_NAME], timeout=30)
        if enable_l2.returncode != 0:
            raise HelperError(
                "scutarius-l2.service enable: "
                + (enable_l2.stderr.strip() or enable_l2.stdout.strip())
            )

        applied = run(["netplan", "apply"], timeout=90)
        if applied.returncode != 0:
            raise HelperError("netplan apply: " + (applied.stderr.strip() or applied.stdout.strip()))
        # netplan/networkd removes obsolete .netdev files but does not delete
        # already-created virtual devices (observed with VXLAN). Clean up
        # removed scutarius-managed VLAN/bridge/bond/VXLAN devices explicitly.
        _delete_stale_links(old_virtuals - new_virtuals)

        l2_proc = run(["systemctl", "restart", L2_UNIT_NAME], timeout=200)
        if l2_proc.returncode != 0:
            journal = run(
                ["journalctl", "-u", L2_UNIT_NAME, "-n", "30", "--no-pager"],
                timeout=15,
            ).stdout
            detail = run(
                ["systemctl", "status", L2_UNIT_NAME, "--no-pager", "-l"],
                timeout=15,
            ).stdout
            message = (journal.strip() or detail.strip() or l2_proc.stderr.strip())
            raise HelperError("L2-Konfiguration: " + message[-1800:])

        fw = _apply_firewall_text(firewall_text)
        if not fw.get("ok"):
            raise HelperError("Firewall: " + str(fw.get("error")))

        if state.get("vrrp"):
            run(["systemctl", "enable", "keepalived"], timeout=30)
            ka_restart = run(["systemctl", "restart", "keepalived"], timeout=60)
            if ka_restart.returncode != 0:
                raise HelperError(
                    "keepalived restart: "
                    + (ka_restart.stderr.strip() or ka_restart.stdout.strip())
                )
            if not _wait_unit("keepalived", 20):
                detail = run(
                    ["systemctl", "status", "keepalived", "--no-pager", "-l"],
                    timeout=15,
                ).stdout
                raise HelperError("keepalived startet nicht: " + detail[-1200:])
        else:
            run(["systemctl", "disable", "--now", "keepalived"], timeout=60)

        write_file(DNSMASQ_CONF, dns_text, 0o644)
        if radvd_count:
            write_file(RADVD_CONF, radvd_text, 0o644)
        else:
            RADVD_CONF.unlink(missing_ok=True)
        if kea_count:
            KEA_CONF.parent.mkdir(parents=True, exist_ok=True)
            write_file(KEA_CONF, kea_text, 0o644)
        else:
            KEA_CONF.unlink(missing_ok=True)
        if ndppd_count:
            write_file(NDPPD_CONF, ndppd_text, 0o644)
        else:
            NDPPD_CONF.unlink(missing_ok=True)
        cluster_active = False
        try:
            cluster_active = bool(_load_cluster_state().get("enabled"))
        except HelperError:
            cluster_active = False
        if cluster_active:
            sync = _cluster_services_sync(state)
            if not sync.get("ok"):
                raise HelperError(
                    "Cluster-Dienste: " + str(sync.get("error") or "unbekannter Fehler")
                )
        else:
            if dns_active:
                run(["systemctl", "enable", "dnsmasq"], timeout=30)
                run(["systemctl", "restart", "dnsmasq"], timeout=60)
                if not _wait_unit("dnsmasq", 20):
                    raise HelperError("dnsmasq startet nicht")
            else:
                run(["systemctl", "disable", "--now", "dnsmasq"], timeout=60)
            if radvd_count:
                run(["systemctl", "enable", "radvd"], timeout=30)
                run(["systemctl", "restart", "radvd"], timeout=60)
                if not _wait_unit("radvd", 20):
                    detail = run(["journalctl", "-u", "radvd", "-n", "30", "--no-pager"], timeout=15).stdout
                    raise HelperError("radvd startet nicht: " + detail.strip()[-1200:])
            else:
                run(["systemctl", "disable", "--now", "radvd"], timeout=60)
            if kea_count:
                run(["systemctl", "enable", "kea-dhcp6-server"], timeout=30)
                run(["systemctl", "restart", "kea-dhcp6-server"], timeout=60)
                if not _wait_unit("kea-dhcp6-server", 20):
                    detail = run(["journalctl", "-u", "kea-dhcp6-server", "-n", "30", "--no-pager"], timeout=15).stdout
                    raise HelperError("kea-dhcp6 startet nicht: " + detail.strip()[-1200:])
            else:
                run(["systemctl", "disable", "--now", "kea-dhcp6-server"], timeout=60)
            if ndppd_count:
                run(["systemctl", "enable", NDPPD_UNIT_NAME], timeout=30)
                run(["systemctl", "restart", NDPPD_UNIT_NAME], timeout=60)
                if not _wait_unit(NDPPD_UNIT_NAME, 20):
                    detail = run(
                        ["journalctl", "-u", NDPPD_UNIT_NAME, "-n", "30", "--no-pager"],
                        timeout=15,
                    ).stdout
                    raise HelperError("ndppd startet nicht: " + detail.strip()[-1200:])
            else:
                run(["systemctl", "disable", "--now", NDPPD_UNIT_NAME], timeout=60)

        _apply_resolver_state(state)

        ip_check = run(["ip", "-o", "-4", "addr", "show"], timeout=15)
        if management["ip"] not in ip_check.stdout:
            raise HelperError(f"Management-IP {management['ip']} ist nicht aktiv")

        cfg = read_json(CONFIG_FILE, {})
        old_ip = str(cfg.get("management_ip", ""))
        cfg["management_ip"] = management["ip"]
        cfg["management_interface"] = management["interface"]
        cfg["gui_port"] = int(cfg.get("gui_port", 8443))
        write_file(CONFIG_FILE, json.dumps(cfg, indent=2) + "\n", 0o600)
        _chown_scutarius(CONFIG_FILE)

        _write_network_state(state)
        _write_applied(state)

        if not initial:
            home_result = _sync_suricata_home_net(network_state=state)
            if not home_result.get("ok"):
                raise HelperError(
                    "Suricata HOME_NET: "
                    + str(home_result.get("error") or "unbekannter Fehler")
                )
            _log_net(
                "APPLY HOME_NET "
                + (",".join(home_result.get("home_net") or []) or "-")
                + (" (restart)" if home_result.get("restarted") else "")
            )

        if initial:
            cfg_now = read_json(CONFIG_FILE, {})
            hostname = str(cfg_now.get("hostname") or "").strip()
            fqdn = str(cfg_now.get("fqdn") or "").strip()
            if hostname:
                _apply_os_hostname(hostname, fqdn)

        if not initial and management["ip"] != old_ip:
            if not _restart_scutarius_detached(token[:8], 3):
                raise HelperError("WebGUI konnte nicht neu gestartet werden")
            _log_net(f"GUI restart scheduled for {management['ip']}")

        if initial:
            _log_net(f"APPLY initial done token={token[:8]}")
            return {"ok": True, "pending": None, "management": management, "adopt": adopt}
        _log_net(f"APPLY pending token={token[:8]} expires={expires}")
        return {"ok": True, "pending": pending, "management": management, "adopt": adopt}
    except Exception as exc:  # noqa: BLE001 - rollback on any failure
        if unit:
            _cancel_timer({"unit": unit})
        _clear_pending()
        _log_net(f"APPLY FAILED: {exc}")
        try:
            _restore_network(backup)
        except Exception as restore_exc:  # noqa: BLE001
            _log_net(f"ROLLBACK FAILED: {restore_exc}")
        return {"ok": False, "error": str(exc)}


def dhcp_leases() -> dict:
    """Return active dnsmasq (DHCPv4) and Kea (DHCPv6) leases for the GUI."""
    data = leasemod.collect_leases(now=int(time.time()))
    try:
        raw = read_json(INTERFACES_FILE, {})
    except HelperError:
        raw = {}
    interfaces = raw.get("interfaces", []) if isinstance(raw, dict) else []
    leasemod.attach_interfaces(data.get("ipv4", []), interfaces)
    leasemod.attach_interfaces(data.get("ipv6", []), interfaces)
    data["services"] = {
        "dnsmasq": service_state("dnsmasq"),
        "kea_dhcp6": service_state("kea-dhcp6-server"),
        "ndppd": service_state(NDPPD_UNIT_NAME),
    }
    try:
        cluster_state = _load_cluster_state()
        runtime = _load_cluster_runtime()
        data["cluster"] = {
            "enabled": bool(cluster_state.get("enabled")),
            "master": _cluster_local_master(cluster_state)
            if cluster_state.get("enabled")
            else True,
            "node_id": cluster_state.get("node_id", ""),
            "lease_sync": bool(cluster_state.get("lease_sync")),
            "last_received": runtime.get("last_lease_received") or {},
            "last_sent": runtime.get("last_lease_sync") or {},
        }
    except HelperError:
        data["cluster"] = {"enabled": False, "master": True}
    return {"ok": True, **data}


def interfaces_status() -> dict:
    inv = ifaces.inventory()
    raw = read_json(INTERFACES_FILE, None)
    adopted = bool(isinstance(raw, dict) and raw.get("adopted"))
    errors: list[str] = []
    state = None
    proposal = None

    if adopted:
        try:
            state = ifaces.normalize_state(raw, inv)
        except ifaces.InterfaceError as exc:
            errors.append(str(exc))
            try:
                state = ifaces.normalize_state(raw, inv, strict=False)
            except ifaces.InterfaceError as exc2:
                errors.append(str(exc2))
                state = raw
    else:
        try:
            proposal = ifaces.state_from_netplan(inv)
            state = proposal
        except (ifaces.InterfaceError, rules.RuleError) as exc:
            errors.append(str(exc))
            state = ifaces.default_state()

    pending = _read_pending()
    unused = []
    try:
        unused = ifaces.unused_physical(state or ifaces.default_state(), inv)
    except Exception:  # noqa: BLE001
        pass

    try:
        keepalived_active = service_state("keepalived") == "active"
    except Exception:  # noqa: BLE001
        keepalived_active = False
    result = {
        "adopted": adopted,
        "state": state,
        "zones": (state or {}).get("zones", ifaces.default_zones()),
        "interfaces": (state or {}).get("interfaces", []),
        "vrrp": (state or {}).get("vrrp", []),
        "dhcp_static": (state or {}).get("dhcp_static", []),
        "dns_static": (state or {}).get("dns_static", []),
        "keepalived_active": keepalived_active,
        "management": (state or {}).get("management"),
        "inventory": inv,
        "unused_physical": unused,
        "pending": pending,
        "errors": errors,
        "dns": (state or {}).get("dns", {"upstream": ifaces.DEFAULT_UPSTREAM}),
    }
    if not adopted:
        result["proposal"] = proposal
        if proposal:
            try:
                result["proposal_netplan"] = ifaces.render_netplan(proposal)
                result["proposal_dnsmasq"], _ = ifaces.render_dnsmasq(proposal, include_vpn=_dnsmasq_include_vpn())
            except Exception as exc:  # noqa: BLE001
                errors.append(str(exc))
        else:
            result["proposal_netplan"] = ""
            result["proposal_dnsmasq"] = ""
    return result


def _installer_base_state(inv: list[dict]) -> dict:
    try:
        return ifaces.state_from_netplan(inv)
    except (ifaces.InterfaceError, rules.RuleError):
        return ifaces.default_state()


def _installer_build(raw_text: str) -> dict:
    payload = installermod.validate_payload(raw_text, None)
    inv = ifaces.inventory()
    base = _installer_base_state(inv)
    cfg = read_json(CONFIG_FILE, {})
    try:
        return installermod.build_state(copy.deepcopy(payload), base, inv, cfg)
    except (installermod.InstallerError, ifaces.InterfaceError) as exc:
        raise HelperError(str(exc)) from exc


def installer_plan(raw_text: str) -> dict:
    raw = read_json(INTERFACES_FILE, None)
    if isinstance(raw, dict) and raw.get("adopted"):
        return {"ok": False, "error": "Netzwerk wurde bereits uebernommen"}
    built = _installer_build(raw_text)
    state = built["state"]
    cfg_updates = built["config_updates"]
    try:
        netplan_text = ifaces.render_netplan(state)
        dns_text, _dns_active = ifaces.render_dnsmasq(state, include_vpn=_dnsmasq_include_vpn())
        radvd_text, radvd_count = ifaces.render_radvd(state)
        kea_text, kea_count = ifaces.render_kea_dhcp6(state)
        ndppd_text, ndppd_count = ifaces.render_ndppd(state)
        firewall_text = _render_firewall_for(state, cfg_override=cfg_updates)
        keepalived_text = ifaces.render_keepalived(
            state, router_id=str((cfg_updates or config()).get("hostname") or "fw01")
        )
        l2_text = ifaces.render_l2_script(state)
        _dnsmasq_test(dns_text)
        if radvd_count:
            _radvd_test(radvd_text)
        if kea_count:
            _kea_test(kea_text)
        if ndppd_count:
            _ndppd_test(ndppd_text)
        _validate_l2_script_syntax(l2_text)
        if state.get("vrrp"):
            _validate_keepalived_text(keepalived_text)
        _check_rstp_requirements(state)
    except (ifaces.InterfaceError, rules.RuleError, HelperError) as exc:
        raise HelperError(str(exc)) from exc
    return {
        "ok": True,
        "summary": built["summary"],
        "netplan": netplan_text,
        "dnsmasq": dns_text,
        "firewall": firewall_text,
        "management": state.get("management"),
    }


def installer_apply(raw_text: str) -> dict:
    if _read_pending() is not None:
        return {"ok": False, "error": "Es laeuft noch eine Bestaetigung"}
    raw = read_json(INTERFACES_FILE, None)
    if isinstance(raw, dict) and raw.get("adopted"):
        return {"ok": False, "error": "Netzwerk wurde bereits uebernommen"}
    built = _installer_build(raw_text)
    result = _apply_network(
        built["state"],
        adopt=True,
        cfg_updates=built["config_updates"],
    )
    if result.get("ok"):
        result["summary"] = built["summary"]
    return result


def interfaces_plan() -> dict:
    raw = read_json(INTERFACES_FILE, None)
    if not isinstance(raw, dict) or not raw.get("adopted"):
        return {"ok": False, "error": "Netzwerk wurde noch nicht uebernommen"}
    inv = ifaces.inventory()
    try:
        state = ifaces.normalize_state(raw, inv)
        netplan_text = ifaces.render_netplan(state)
        dns_text, dns_active = ifaces.render_dnsmasq(
            state, include_vpn=_dnsmasq_include_vpn()
        )
        radvd_text, radvd_count = ifaces.render_radvd(state)
        kea_text, kea_count = ifaces.render_kea_dhcp6(state)
        ndppd_text, ndppd_count = ifaces.render_ndppd(state)
        firewall_text = _render_firewall_for(state)
        keepalived_text = ifaces.render_keepalived(
            state, router_id=str(config().get("hostname") or "fw01")
        )
        stp_conf_text = ifaces.render_bridge_stp_conf(state)
        l2_text = ifaces.render_l2_script(state)
        _dnsmasq_test(dns_text)
        if radvd_count:
            _radvd_test(radvd_text)
        if kea_count:
            _kea_test(kea_text)
        if ndppd_count:
            _ndppd_test(ndppd_text)
        _validate_l2_script_syntax(l2_text)
        if state.get("vrrp"):
            _validate_keepalived_text(keepalived_text)
        _check_rstp_requirements(state)
    except (ifaces.InterfaceError, rules.RuleError, HelperError) as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "netplan": netplan_text,
        "dnsmasq": dns_text,
        "radvd": radvd_text,
        "kea_dhcp6": kea_text,
        "ndppd": ndppd_text,
        "ndppd_count": ndppd_count,
        "firewall": firewall_text,
        "keepalived": keepalived_text,
        "bridge_stp": stp_conf_text,
        "l2_script": l2_text,
        "dns_active": dns_active,
        "management": state.get("management"),
        "pending": _read_pending(),
    }


def interfaces_adopt() -> dict:
    if _read_pending() is not None:
        return {"ok": False, "error": "Es laeuft noch eine Bestaetigung"}
    inv = ifaces.inventory()
    try:
        proposal = ifaces.state_from_netplan(inv)
    except (ifaces.InterfaceError, rules.RuleError) as exc:
        return {"ok": False, "error": str(exc)}
    proposal["adopted"] = True
    return _apply_network(proposal, adopt=True)


def interfaces_l2_regenerate() -> dict:
    """Regenerate only the L2 runtime script/unit from persisted state."""
    raw = read_json(INTERFACES_FILE, None)
    if not isinstance(raw, dict) or not raw.get("adopted"):
        return {"ok": False, "error": "Netzwerk wurde noch nicht uebernommen"}
    try:
        inv = ifaces.inventory()
        state = ifaces.normalize_state(raw, inv)
        l2_text = ifaces.render_l2_script(state)
        _validate_l2_script_syntax(l2_text)
    except (ifaces.InterfaceError, HelperError) as exc:
        return {"ok": False, "error": str(exc)}
    try:
        write_file(L2_SCRIPT, l2_text, 0o755)
        L2_UNIT.parent.mkdir(parents=True, exist_ok=True)
        write_file(L2_UNIT, L2_UNIT_TEXT, 0o644)
        for cmd, label, timeout in (
            (["systemctl", "daemon-reload"], "daemon-reload", 30),
            (["systemctl", "enable", L2_UNIT_NAME], "enable " + L2_UNIT_NAME, 30),
            (["systemctl", "restart", L2_UNIT_NAME], "restart " + L2_UNIT_NAME, 200),
        ):
            proc = run(cmd, timeout=timeout)
            if proc.returncode != 0:
                raise HelperError(f"{label}: " + (proc.stderr.strip() or proc.stdout.strip())[:800])
    except (HelperError, OSError) as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "service": L2_UNIT_NAME, "script": str(L2_SCRIPT), "active": service_state(L2_UNIT_NAME)}


def interfaces_apply() -> dict:
    if _read_pending() is not None:
        return {"ok": False, "error": "Es laeuft noch eine Bestaetigung"}
    raw = read_json(INTERFACES_FILE, None)
    if not isinstance(raw, dict) or not raw.get("adopted"):
        return {"ok": False, "error": "Netzwerk wurde noch nicht uebernommen"}
    inv = ifaces.inventory()
    try:
        state = ifaces.normalize_state(raw, inv)
    except ifaces.InterfaceError as exc:
        return {"ok": False, "error": str(exc)}
    return _apply_network(state, adopt=False)


def interfaces_apply_initial() -> dict:
    """Apply the installer-provided interface state without a rollback timer."""
    if _read_pending() is not None:
        return {"ok": False, "error": "Es laeuft noch eine Bestaetigung"}
    raw = read_json(INTERFACES_FILE, None)
    if not isinstance(raw, dict) or not raw.get("adopted"):
        return {"ok": False, "error": "Netzwerk wurde noch nicht uebernommen"}
    inv = ifaces.inventory()
    try:
        state = ifaces.normalize_state(raw, inv)
    except ifaces.InterfaceError as exc:
        return {"ok": False, "error": str(exc)}
    return _apply_network(state, adopt=True, initial=True)


def interfaces_confirm(token: str) -> dict:
    pending = _read_pending()
    if pending is None:
        return {"ok": False, "error": "Keine offene Bestaetigung"}
    if not secrets.compare_digest(str(pending.get("token", "")), str(token or "")):
        return {"ok": False, "error": "Bestätigungstoken ungueltig"}
    if pending.get("expired"):
        return {"ok": False, "error": "Bestaetigungszeit abgelaufen - Rollback laeuft bereits"}
    _cancel_timer(pending)
    _clear_pending()
    _log_net(f"APPLY confirmed token={str(token)[:8]}")
    return {"ok": True, "management": pending.get("management")}


def interfaces_rollback() -> dict:
    pending = _read_pending()
    if pending is None:
        return {"ok": False, "error": "Keine offene Bestaetigung"}
    _cancel_timer(pending)
    backup = Path(str(pending.get("backup") or ""))
    if not str(backup):
        _clear_pending()
        return {"ok": False, "error": "Backup fehlt"}
    _restore_network(backup)
    _clear_pending()
    _log_net(f"APPLY rolled back token={str(pending.get('token'))[:8]}")
    return {"ok": True}


def interfaces_rollback_timer(token: str) -> dict:
    pending = _read_pending()
    if pending is None:
        return {"ok": False, "error": "Keine offene Bestaetigung"}
    if not secrets.compare_digest(str(pending.get("token", "")), str(token or "")):
        return {"ok": False, "error": "Token passt nicht"}
    backup = Path(str(pending.get("backup") or ""))
    _restore_network(backup)
    _clear_pending()
    _log_net(f"APPLY auto-rollback token={str(token)[:8]}")
    return {"ok": True}


# --------------------------------------------------------------------------
# dashboard telemetry
# --------------------------------------------------------------------------
def _read_int(path: Path, default: int = 0) -> int:
    try:
        return int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return default


def dashboard_data() -> dict:
    now = time.time()
    try:
        uptime = float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        uptime = 0.0
    try:
        load = [round(value, 2) for value in os.getloadavg()]
    except OSError:
        load = [0.0, 0.0, 0.0]

    cpu = {
        "user": 0, "nice": 0, "system": 0, "idle": 0, "iowait": 0,
        "irq": 0, "softirq": 0, "steal": 0, "total": 0,
    }
    try:
        first = Path("/proc/stat").read_text().splitlines()[0].split()
        values = [int(item) for item in first[1:9]]
        values += [0] * (8 - len(values))
        cpu = {
            "user": values[0], "nice": values[1], "system": values[2],
            "idle": values[3], "iowait": values[4], "irq": values[5],
            "softirq": values[6], "steal": values[7],
            "total": sum(values),
        }
    except (OSError, ValueError, IndexError):
        pass

    meminfo: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            try:
                meminfo[key] = int(rest.strip().split()[0]) * 1024
            except (ValueError, IndexError):
                continue
    except OSError:
        pass
    mem = {
        "total": meminfo.get("MemTotal", 0),
        "free": meminfo.get("MemFree", 0),
        "available": meminfo.get("MemAvailable", meminfo.get("MemFree", 0)),
        "swap_total": meminfo.get("SwapTotal", 0),
        "swap_free": meminfo.get("SwapFree", 0),
    }
    try:
        disk_usage = shutil.disk_usage("/")
        disk = {"total": disk_usage.total, "used": disk_usage.used, "free": disk_usage.free}
    except OSError:
        disk = {"total": 0, "used": 0, "free": 0}

    net: dict[str, dict] = {}
    try:
        for entry in sorted(Path("/sys/class/net").iterdir()):
            name = entry.name
            stats = entry / "statistics"
            try:
                operstate = (entry / "operstate").read_text().strip()
            except OSError:
                operstate = "unknown"
            net[name] = {
                "rx_bytes": _read_int(stats / "rx_bytes"),
                "tx_bytes": _read_int(stats / "tx_bytes"),
                "rx_packets": _read_int(stats / "rx_packets"),
                "tx_packets": _read_int(stats / "tx_packets"),
                "rx_errors": _read_int(stats / "rx_errors"),
                "tx_errors": _read_int(stats / "tx_errors"),
                "rx_dropped": _read_int(stats / "rx_dropped"),
                "tx_dropped": _read_int(stats / "tx_dropped"),
                "operstate": ifaces.link_state(name, operstate),
                "speed": _read_int(entry / "speed", -1),
                "mtu": _read_int(entry / "mtu"),
            }
    except OSError:
        pass

    page_size = os.sysconf("SC_PAGE_SIZE")
    processes: list[dict] = []
    try:
        proc_dirs = list(Path("/proc").iterdir())
    except OSError:
        proc_dirs = []
    for entry in proc_dirs:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            stat_text = (entry / "stat").read_text()
            lpar = stat_text.find("(")
            rpar = stat_text.rfind(")")
            comm = stat_text[lpar + 1:rpar]
            fields = stat_text[rpar + 2:].split()
            state = fields[0]
            utime = int(fields[11])
            stime = int(fields[12])
            starttime = int(fields[19])
            rss_pages = int(fields[21])
        except (OSError, ValueError, IndexError):
            continue
        user = "?"
        try:
            for line in (entry / "status").read_text().splitlines():
                if line.startswith("Uid:"):
                    uid = int(line.split()[1])
                    try:
                        user = pwd.getpwuid(uid).pw_name
                    except KeyError:
                        user = str(uid)
                    break
        except (OSError, ValueError, IndexError):
            pass
        try:
            raw_cmd = (entry / "cmdline").read_bytes()
            command = " ".join(
                part.decode("utf-8", "replace") for part in raw_cmd.split(b"\0") if part
            )[:200]
        except OSError:
            command = ""
        if not command:
            command = comm
        processes.append(
            {
                "pid": pid,
                "name": comm[:64],
                "user": user,
                "state": state,
                "cpu_ticks": utime + stime,
                "starttime": starttime,
                "rss_kb": rss_pages * page_size // 1024,
                "command": command,
            }
        )

    return {
        "ok": True,
        "time": now,
        "uptime": uptime,
        "load": load,
        "cpu_count": os.cpu_count() or 1,
        "cpu": cpu,
        "mem": mem,
        "disk": disk,
        "cpu_temp": sysinfo.read_cpu_temperature(),
        "net": net,
        "processes": processes,
    }


# --------------------------------------------------------------------------
# NTP (chrony)
# --------------------------------------------------------------------------
def ntp_status() -> dict:
    errors: list[str] = []
    raw = read_json(NTP_FILE, None)
    if raw is None:
        state = systemconf.default_ntp()
    else:
        try:
            state = systemconf.normalize_ntp(raw)
        except systemconf.SystemConfigError as exc:
            errors.append(str(exc))
            state = systemconf.default_ntp()
    tracking = run(["chronyc", "tracking"], timeout=8)
    sources = run(["chronyc", "sources"], timeout=8)
    return {
        "ok": True,
        "state": state,
        "service": service_state("chrony"),
        "tracking": (tracking.stdout or tracking.stderr).strip(),
        "sources": (sources.stdout or sources.stderr).strip(),
        "errors": errors,
    }


def _write_root_bytes(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.chmod(tmp, mode)
    try:
        shutil.chown(tmp, "root", "root")
    except (OSError, LookupError):
        pass
    os.replace(tmp, path)


def _snapshot_paths(paths: list[Path]) -> dict[Path, tuple[bytes, int] | None]:
    snap: dict[Path, tuple[bytes, int] | None] = {}
    for path in paths:
        if path.exists() and path.is_file():
            snap[path] = (path.read_bytes(), path.stat().st_mode & 0o777)
        else:
            snap[path] = None
    return snap


def _restore_paths(snap: dict[Path, tuple[bytes, int] | None]) -> None:
    for path, data in snap.items():
        if data is None:
            path.unlink(missing_ok=True)
        else:
            _write_root_bytes(path, data[0], data[1])


def ntp_apply() -> dict:
    raw = read_json(NTP_FILE, None)
    state = systemconf.default_ntp() if raw is None else raw
    try:
        state = systemconf.normalize_ntp(state)
        sources_text = systemconf.render_chrony_sources(state)
        conf_text = systemconf.render_chrony_conf(state)
    except systemconf.SystemConfigError as exc:
        return {"ok": False, "error": str(exc)}

    disabled_ubuntu = CHRONY_DISABLED_DIR / CHRONY_UBUNTU_SOURCES.name
    snap = _snapshot_paths(
        [CHRONY_SOURCES, CHRONY_CONF, CHRONY_UBUNTU_SOURCES, disabled_ubuntu]
    )
    try:
        CHRONY_SOURCES.parent.mkdir(parents=True, exist_ok=True)
        CHRONY_CONF.parent.mkdir(parents=True, exist_ok=True)
        _write_root_bytes(CHRONY_SOURCES, sources_text.encode("utf-8"), 0o644)
        _write_root_bytes(CHRONY_CONF, conf_text.encode("utf-8"), 0o644)
        if CHRONY_UBUNTU_SOURCES.exists():
            CHRONY_DISABLED_DIR.mkdir(parents=True, exist_ok=True)
            shutil.move(str(CHRONY_UBUNTU_SOURCES), str(disabled_ubuntu))
    except OSError as exc:
        _restore_paths(snap)
        return {"ok": False, "error": f"chrony-Konfiguration nicht schreibbar: {exc}"}

    check = run(["chronyd", "-p", "-f", "/etc/chrony/chrony.conf"], timeout=20)
    if check.returncode != 0:
        detail = (check.stderr or check.stdout).strip().splitlines()
        _restore_paths(snap)
        return {
            "ok": False,
            "error": "chronyd -p: " + (" | ".join(detail[-3:]) or "Konfiguration ungueltig"),
        }

    restart = run(["systemctl", "restart", "chrony"], timeout=40)
    if restart.returncode != 0 or not _wait_unit("chrony", 15):
        journal = run(
            ["journalctl", "-u", "chrony", "-n", "8", "--no-pager", "-o", "cat"],
            timeout=15,
        ).stdout.strip()
        detail = restart.stderr.strip() or (journal.splitlines()[-1] if journal else "")
        if not detail:
            detail = f"Status {service_state('chrony')}"
        _restore_paths(snap)
        run(["systemctl", "restart", "chrony"], timeout=30)
        return {"ok": False, "error": f"chrony startet nicht: {detail}"}

    fw = apply_firewall()
    if not fw.get("ok"):
        _restore_paths(snap)
        run(["systemctl", "restart", "chrony"], timeout=30)
        return {"ok": False, "error": "Firewall: " + str(fw.get("error"))}
    return {
        "ok": True,
        "service": service_state("chrony"),
        "client_enabled": bool(state["client_enabled"]),
        "server_enabled": bool(state["server_enabled"]),
        "allow": state["allow"],
    }


# --------------------------------------------------------------------------
# SSH login policy (Phase 76)
# --------------------------------------------------------------------------
def _ssh_service_states() -> dict:
    return {
        "ssh": service_state("ssh.service"),
        "sshd": service_state("sshd.service"),
        "ssh_socket": service_state("ssh.socket"),
    }


def _sshd_command(args: list[str]) -> subprocess.CompletedProcess | None:
    try:
        return run(["sshd", *args], timeout=20)
    except OSError:
        return None


def _load_ssh_state() -> tuple[dict, list[str]]:
    errors: list[str] = []
    raw = read_json(SSH_FILE, None)
    if raw is None:
        return sshmod.default_state(), errors
    try:
        return sshmod.normalize_state(raw), errors
    except sshmod.SshConfigError as exc:
        errors.append(str(exc))
        return sshmod.default_state(), errors


def ssh_status() -> dict:
    state, errors = _load_ssh_state()
    expected = sshmod.render_sshd_config(state)
    current = ""
    exists = SSHD_CONFIG.is_file()
    if exists:
        try:
            current = SSHD_CONFIG.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"{SSHD_CONFIG} nicht lesbar: {exc}")
    in_sync = bool(exists and current == expected)
    check = _sshd_command(["-t"])
    check_ok = bool(check is not None and check.returncode == 0)
    check_error = ""
    if check is None:
        check_error = "sshd nicht gefunden"
    elif check.returncode != 0:
        lines = (check.stderr or check.stdout or "").strip().splitlines()
        check_error = " | ".join(lines[-3:]) or "sshd -t fehlgeschlagen"
    effective: dict[str, str] = {}
    if check_ok:
        dump = _sshd_command(["-T"])
        if dump is not None and dump.returncode == 0:
            for line in dump.stdout.splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) == 2 and parts[0].lower() in (
                    "passwordauthentication",
                    "kbdinteractiveauthentication",
                    "pubkeyauthentication",
                    "permitrootlogin",
                    "maxauthtries",
                ):
                    effective[parts[0].lower()] = parts[1].strip().lower()
    services = _ssh_service_states()
    return {
        "ok": True,
        "state": state,
        "auth_mode": sshmod.auth_mode(state),
        "password_auth": bool(state["password_auth"]),
        "label": sshmod.AUTH_MODE_LABELS[sshmod.auth_mode(state)],
        "config_file": str(SSHD_CONFIG),
        "config_present": exists,
        "config_in_sync": in_sync,
        "service": {
            **services,
            "active": any(value == "active" for value in services.values()),
        },
        "effective": effective,
        "check_ok": check_ok,
        "check_error": check_error,
        "errors": errors,
    }


def _ssh_reload_config(changed: bool) -> tuple[bool, str, str]:
    """Return (ok, method, error) after applying the SSH daemon config."""
    if not changed:
        return True, "unchanged", ""
    if service_state("ssh.service") == "active":
        proc = run(["systemctl", "reload", "ssh.service"], timeout=20)
        if proc.returncode != 0:
            proc = run(["systemctl", "try-restart", "ssh.service"], timeout=20)
        if proc.returncode != 0:
            return (
                False,
                "ssh.service",
                proc.stderr.strip() or proc.stdout.strip() or "ssh.service reload fehlgeschlagen",
            )
        return True, "ssh.service", ""
    if service_state("sshd.service") == "active":
        proc = run(["systemctl", "reload", "sshd.service"], timeout=20)
        if proc.returncode != 0:
            proc = run(["systemctl", "try-restart", "sshd.service"], timeout=20)
        if proc.returncode != 0:
            return (
                False,
                "sshd.service",
                proc.stderr.strip() or proc.stdout.strip() or "sshd.service reload fehlgeschlagen",
            )
        return True, "sshd.service", ""
    if service_state("ssh.socket") == "active":
        # Socket activation: the next SSH connection reads the new config.
        return True, "ssh.socket", ""
    proc = run(["systemctl", "enable", "--now", "ssh.socket"], timeout=30)
    if proc.returncode == 0:
        return True, "ssh.socket-started", ""
    proc = run(["systemctl", "enable", "--now", "ssh.service"], timeout=30)
    if proc.returncode == 0:
        return True, "ssh.service-started", ""
    return (
        False,
        "inactive",
        proc.stderr.strip()
        or proc.stdout.strip()
        or "weder ssh.service noch ssh.socket aktiv",
    )


def ssh_apply() -> dict:
    raw = read_json(SSH_FILE, None)
    if raw is None:
        state = sshmod.default_state()
        try:
            write_file(
                SSH_FILE,
                json.dumps(state, indent=2, ensure_ascii=False) + "\n",
                0o600,
            )
            _chown_scutarius(SSH_FILE)
        except OSError as exc:
            return {"ok": False, "error": f"ssh.json nicht schreibbar: {exc}"}
    else:
        try:
            state = sshmod.normalize_state(raw)
        except sshmod.SshConfigError as exc:
            return {"ok": False, "error": str(exc)}
    text = sshmod.render_sshd_config(state)
    snap = _snapshot_paths([SSHD_CONFIG])
    changed = True
    try:
        if SSHD_CONFIG.is_file() and SSHD_CONFIG.read_text(encoding="utf-8") == text:
            changed = False
        else:
            SSHD_CONFIG.parent.mkdir(parents=True, exist_ok=True)
            _write_root_bytes(SSHD_CONFIG, text.encode("utf-8"), 0o644)
    except OSError as exc:
        _restore_paths(snap)
        return {"ok": False, "error": f"SSH-Konfiguration nicht schreibbar: {exc}"}

    check = _sshd_command(["-t"])
    if check is None:
        _restore_paths(snap)
        return {"ok": False, "error": "sshd nicht gefunden"}
    if check.returncode != 0:
        lines = (check.stderr or check.stdout or "").strip().splitlines()
        _restore_paths(snap)
        return {
            "ok": False,
            "error": "sshd -t: " + (" | ".join(lines[-3:]) or "Konfiguration ungueltig"),
        }

    reloaded, method, error = _ssh_reload_config(changed)
    if not reloaded:
        _restore_paths(snap)
        if service_state("ssh.service") == "active":
            run(["systemctl", "reload", "ssh.service"], timeout=20)
        elif service_state("sshd.service") == "active":
            run(["systemctl", "reload", "sshd.service"], timeout=20)
        return {
            "ok": False,
            "error": f"SSH-Konfiguration geschrieben, aber Neuladen fehlgeschlagen: {error}",
        }
    return {
        "ok": True,
        "state": state,
        "auth_mode": sshmod.auth_mode(state),
        "password_auth": bool(state["password_auth"]),
        "label": sshmod.AUTH_MODE_LABELS[sshmod.auth_mode(state)],
        "config_file": str(SSHD_CONFIG),
        "changed": changed,
        "reload": method,
        "service": _ssh_service_states(),
    }


# --------------------------------------------------------------------------
# certificate store (Phase 1 foundation)
# --------------------------------------------------------------------------
def _cert_clean_name(value: object) -> str:
    name = " ".join(str(value or "").split())[:64]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}", name):
        raise HelperError(
            "Ungueltiger Zertifikatsname (2-64 Zeichen: Buchstaben, Ziffern, Leerzeichen, . _ -)"
        )
    return name


def _cert_validate_cn(value: object) -> str:
    cn = str(value or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", cn):
        raise HelperError("Ungueltiger Common Name (CN)")
    return cn


def _cert_validate_san(value: object) -> str:
    item = str(value or "").strip()
    if not item:
        raise HelperError("Leerer SAN-Eintrag")
    kind = ""
    if ":" in item and item.split(":", 1)[0].upper() in ("DNS", "IP"):
        kind, item = item.split(":", 1)
        kind = kind.upper()
        item = item.strip()
    if kind in ("", "IP"):
        try:
            address = ipaddress.ip_address(item)
            return "IP:" + str(address)
        except ValueError:
            if kind == "IP":
                raise HelperError(f"Ungueltige SAN-IP: {item!r}")
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", item) or ".." in item:
        raise HelperError(f"Ungueltiger SAN-Hostname: {item!r}")
    return "DNS:" + item


def _cert_openssl_info(cert_path: Path) -> dict:
    info = {
        "subject": "", "issuer": "", "not_before": "", "not_after": "",
        "fingerprint_sha256": "", "san": "",
    }
    proc = run(
        [
            "openssl", "x509", "-in", str(cert_path), "-noout",
            "-subject", "-issuer", "-startdate", "-enddate", "-fingerprint", "-sha256",
        ],
        timeout=15,
    )
    if proc.returncode != 0:
        return info
    for line in proc.stdout.splitlines():
        low = line.lower()
        if low.startswith("subject="):
            info["subject"] = line.split("=", 1)[1].strip()
        elif low.startswith("issuer="):
            info["issuer"] = line.split("=", 1)[1].strip()
        elif low.startswith("notbefore="):
            info["not_before"] = line.split("=", 1)[1].strip()
        elif low.startswith("notafter="):
            info["not_after"] = line.split("=", 1)[1].strip()
        elif "fingerprint" in low and "=" in line:
            info["fingerprint_sha256"] = line.split("=", 1)[1].strip()
    san = run(
        ["openssl", "x509", "-in", str(cert_path), "-noout", "-ext", "subjectAltName"],
        timeout=15,
    )
    if san.returncode == 0 and san.stdout.strip():
        lines = san.stdout.splitlines()
        collected: list[str] = []
        capture = False
        for line in lines:
            low = line.lower()
            if "subject alternative name" in low:
                capture = True
                if ":" in line:
                    tail = line.split(":", 1)[1].strip()
                    if tail:
                        collected.append(tail)
                continue
            if capture:
                if line and not line[0].isspace():
                    break
                value = line.strip()
                if value:
                    collected.append(value)
        info["san"] = " ".join(collected).strip()
    return info


def _ensure_cert_store() -> None:
    CERT_STORE.mkdir(parents=True, exist_ok=True)
    try:
        shutil.chown(CERT_STORE, "root", "root")
    except (OSError, LookupError):
        pass
    os.chmod(CERT_STORE, 0o700)


def _store_cert(
    meta: dict,
    cert_bytes: bytes,
    key_bytes: bytes,
    info: dict,
    extra_files: dict[str, bytes] | None = None,
) -> str:
    _ensure_cert_store()
    cert_id = secrets.token_hex(8)
    work = CERT_STORE / f".tmp-{cert_id}"
    work.mkdir(mode=0o700)
    try:
        _write_root_bytes(work / "cert.pem", cert_bytes, 0o600)
        _write_root_bytes(work / "key.pem", key_bytes, 0o600)
        for filename, content in (extra_files or {}).items():
            if filename not in ("req.csr", "chain.pem"):
                raise HelperError(f"Unerlaubte Zertifikatsdatei {filename}")
            _write_root_bytes(work / filename, content, 0o600)
        meta = dict(meta)
        meta["created"] = int(time.time())
        _write_root_bytes(
            work / "meta.json",
            (json.dumps({**meta, "id": cert_id}, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
            0o600,
        )
        target = CERT_STORE / cert_id
        os.rename(work, target)
        return cert_id
    except Exception:
        shutil.rmtree(work, ignore_errors=True)
        raise


def _cert_public(cert_id: str, meta: dict, info: dict) -> dict:
    return {
        "id": cert_id,
        "name": str(meta.get("name") or cert_id),
        "source": str(meta.get("source") or "unknown"),
        "created": int(meta.get("created") or 0),
        **info,
    }


def cert_list() -> dict:
    certs: list[dict] = []
    if CERT_STORE.is_dir():
        for entry in sorted(CERT_STORE.iterdir()):
            if not entry.is_dir() or not re.fullmatch(r"[a-f0-9]{8,32}", entry.name):
                continue
            cert_path = entry / "cert.pem"
            if not cert_path.exists():
                continue
            meta = read_json(entry / "meta.json", {})
            if not isinstance(meta, dict):
                meta = {}
            info = _cert_openssl_info(cert_path)
            item = _cert_public(entry.name, meta, info)
            item["has_csr"] = (entry / "req.csr").is_file()
            chain_path = entry / "chain.pem"
            item["has_chain"] = chain_path.is_file()
            chain_count = 0
            if item["has_chain"]:
                try:
                    chain_count = chain_path.read_bytes().count(b"-----BEGIN CERTIFICATE-----")
                except OSError:
                    chain_count = 0
            item["chain_count"] = chain_count
            certs.append(item)
    certs.sort(key=lambda item: (item["name"].lower(), item["id"]))
    return {"ok": True, "certificates": certs}


def cert_generate(raw: str) -> dict:
    try:
        data = json.loads(raw or "{}")
        if not isinstance(data, dict):
            raise ValueError("JSON-Objekt erwartet")
        name = _cert_clean_name(data.get("name"))
        cn = _cert_validate_cn(data.get("cn"))
        try:
            days = int(data.get("days") or 825)
        except (TypeError, ValueError) as exc:
            raise ValueError("Ungueltige Gueltigkeitstage") from exc
        if not 1 <= days <= 3650:
            raise ValueError("Gueltigkeit muss zwischen 1 und 3650 Tagen liegen")
        raw_sans = data.get("sans") or []
        if isinstance(raw_sans, str):
            raw_sans = [part for part in re.split(r"[\n,;]+", raw_sans) if part.strip()]
        if not isinstance(raw_sans, list):
            raise ValueError("SAN-Liste ungueltig")
        sans: list[str] = []
        for item in raw_sans:
            san = _cert_validate_san(item)
            if san not in sans:
                sans.append(san)
        if not sans:
            sans = [f"DNS:{cn}"]
        if len(sans) > 16:
            raise ValueError("Hoechstens 16 SAN-Eintraege")
    except (ValueError, HelperError) as exc:
        return {"ok": False, "error": str(exc)}

    _ensure_cert_store()
    work = CERT_STORE / f".tmp-gen-{secrets.token_hex(6)}"
    work.mkdir(mode=0o700)
    cert_path = work / "cert.pem"
    key_path = work / "key.pem"
    try:
        proc = run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:3072", "-sha256",
                "-days", str(days), "-nodes",
                "-keyout", str(key_path), "-out", str(cert_path),
                "-subj", f"/CN={cn}", "-addext", f"subjectAltName={','.join(sans)}",
            ],
            timeout=90,
        )
        if proc.returncode != 0:
            raise HelperError(
                "OpenSSL: " + " | ".join((proc.stderr or proc.stdout).strip().splitlines()[-3:])
            )
        cert_bytes = cert_path.read_bytes()
        key_bytes = key_path.read_bytes()
        info = _cert_openssl_info(cert_path)
        if not info.get("fingerprint_sha256"):
            raise HelperError("Zertifikat konnte nicht gelesen werden")
        meta = {"name": name, "source": "generated", "cn": cn, "sans": sans, "days": days}
        cert_id = _store_cert(meta, cert_bytes, key_bytes, info)
        return {"ok": True, "id": cert_id, "certificate": _cert_public(cert_id, meta, info)}
    except (HelperError, OSError) as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def cert_import(raw: str) -> dict:
    try:
        data = json.loads(raw or "{}")
        if not isinstance(data, dict):
            raise ValueError("JSON-Objekt erwartet")
        name = _cert_clean_name(data.get("name"))
        cert_pem = str(data.get("cert_pem") or "")
        key_pem = str(data.get("key_pem") or "")
        csr_pem = str(data.get("csr_pem") or "")
        chain_pem = str(data.get("chain_pem") or "")
        if not cert_pem or len(cert_pem) > 65536 or "-----BEGIN CERTIFICATE-----" not in cert_pem:
            raise ValueError("PEM-Zertifikat fehlt oder ist zu gross")
        if not key_pem or len(key_pem) > 65536 or "PRIVATE KEY" not in key_pem:
            raise ValueError("PEM-Private-Key fehlt oder ist zu gross")
        if not csr_pem or len(csr_pem) > 65536 or "CERTIFICATE REQUEST" not in csr_pem:
            raise ValueError("PEM-CSR fehlt oder ist zu gross")
        if not chain_pem or len(chain_pem) > 65536 or "-----BEGIN CERTIFICATE-----" not in chain_pem:
            raise ValueError("Intermediate-Zertifikat (PEM) fehlt oder ist zu gross")
        chain_count = chain_pem.count("-----BEGIN CERTIFICATE-----")
        if chain_count > 10:
            raise ValueError("Hoechstens 10 Intermediate-Zertifikate erlaubt")
    except (ValueError, HelperError) as exc:
        return {"ok": False, "error": str(exc)}

    _ensure_cert_store()
    work = CERT_STORE / f".tmp-imp-{secrets.token_hex(6)}"
    work.mkdir(mode=0o700)
    cert_path = work / "cert.pem"
    key_path = work / "key.pem"
    csr_path = work / "req.csr"
    chain_path = work / "chain.pem"
    try:
        _write_root_bytes(cert_path, cert_pem.encode("utf-8"), 0o600)
        _write_root_bytes(key_path, key_pem.encode("utf-8"), 0o600)
        _write_root_bytes(csr_path, csr_pem.encode("utf-8"), 0o600)
        _write_root_bytes(chain_path, chain_pem.encode("utf-8"), 0o600)
        check_cert = run(["openssl", "x509", "-in", str(cert_path), "-noout"], timeout=15)
        if check_cert.returncode != 0:
            raise HelperError(
                "Zertifikat ungueltig: "
                + (check_cert.stderr.strip() or check_cert.stdout.strip())
            )
        check_key = run(
            ["openssl", "pkey", "-in", str(key_path), "-noout", "-passin", "pass:"],
            timeout=15,
        )
        if check_key.returncode != 0:
            raise HelperError(
                "Private-Key ungueltig oder passwortgeschuetzt: "
                + (check_key.stderr.strip() or check_key.stdout.strip())
            )
        check_csr = run(["openssl", "req", "-in", str(csr_path), "-verify", "-noout"], timeout=15)
        if check_csr.returncode != 0:
            raise HelperError(
                "CSR ungueltig oder Signatur fehlerhaft: "
                + ((check_csr.stderr or "") + (check_csr.stdout or "")).strip()[-400:]
            )
        cert_pub = run(
            ["openssl", "x509", "-in", str(cert_path), "-pubkey", "-noout"], timeout=15
        )
        key_pub = run(
            ["openssl", "pkey", "-in", str(key_path), "-pubout", "-passin", "pass:"],
            timeout=15,
        )
        if (
            cert_pub.returncode != 0
            or key_pub.returncode != 0
            or not cert_pub.stdout.strip()
            or cert_pub.stdout.strip() != key_pub.stdout.strip()
        ):
            raise HelperError("Zertifikat und Private-Key passen nicht zusammen")
        csr_pub = run(
            ["openssl", "req", "-in", str(csr_path), "-pubkey", "-noout"], timeout=15
        )
        if (
            csr_pub.returncode != 0
            or not csr_pub.stdout.strip()
            or csr_pub.stdout.strip() != key_pub.stdout.strip()
        ):
            raise HelperError("CSR und Private-Key passen nicht zusammen")
        verify = run(
            [
                "openssl", "verify", "-partial_chain",
                "-CAfile", str(chain_path), str(cert_path),
            ],
            timeout=30,
        )
        verify_out = ((verify.stdout or "") + (verify.stderr or "")).strip()
        if verify.returncode != 0 or ": OK" not in verify_out:
            raise HelperError("Zertifikat passt nicht zum Intermediate-Zertifikat: " + verify_out[-400:])
        info = _cert_openssl_info(cert_path)
        if not info.get("fingerprint_sha256"):
            raise HelperError("Zertifikat konnte nicht gelesen werden")
        meta = {"name": name, "source": "imported", "chain_count": chain_count}
        cert_id = _store_cert(
            meta,
            cert_path.read_bytes(),
            key_path.read_bytes(),
            info,
            extra_files={
                "req.csr": csr_pem.encode("utf-8"),
                "chain.pem": chain_pem.encode("utf-8"),
            },
        )
        public = {
            **_cert_public(cert_id, meta, info),
            "has_csr": True,
            "has_chain": True,
            "chain_count": chain_count,
        }
        return {"ok": True, "id": cert_id, "certificate": public}
    except (HelperError, OSError, ValueError) as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def cert_delete(cert_id: str) -> dict:
    value = str(cert_id or "").strip().lower()
    if not re.fullmatch(r"[a-f0-9]{8,32}", value):
        return {"ok": False, "error": "Ungueltige Zertifikats-ID"}
    target = CERT_STORE / value
    try:
        if target.resolve().parent != CERT_STORE.resolve() or not target.is_dir():
            return {"ok": False, "error": "Zertifikat nicht gefunden"}
        shutil.rmtree(target)
    except OSError as exc:
        return {"ok": False, "error": f"Zertifikat konnte nicht geloescht werden: {exc}"}
    return {"ok": True, "deleted": value}


# --------------------------------------------------------------------------
# system power
# --------------------------------------------------------------------------
def system_power(action: str) -> dict:
    if action not in ("reboot", "poweroff"):
        return {"ok": False, "error": "Unbekannte Energie-Aktion"}
    label = "Neustart" if action == "reboot" else "Herunterfahren"
    unit = f"scutarius-{action}-{secrets.token_hex(3)}"
    proc = run(
        [
            "systemd-run", "--unit", unit, "--collect",
            "/bin/bash", "-c", f"sleep 2; /bin/systemctl {action}",
        ],
        timeout=15,
    )
    if proc.returncode != 0:
        return {
            "ok": False,
            "error": proc.stderr.strip() or proc.stdout.strip() or f"{label} konnte nicht geplant werden",
        }
    return {"ok": True, "action": action, "message": f"{label} in 2 Sekunden"}


# --------------------------------------------------------------------------
# system
# --------------------------------------------------------------------------
def status() -> dict:
    cfg = config()
    meminfo = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            meminfo[key] = int(rest.strip().split()[0]) * 1024
    except OSError:
        pass
    mem_total = meminfo.get("MemTotal", 0)
    mem_avail = meminfo.get("MemAvailable", 0)
    disk = shutil.disk_usage("/")

    interfaces = []
    try:
        proc = run(["ip", "-o", "-4", "addr", "show"], timeout=10)
        seen = set()
        for line in proc.stdout.splitlines():
            fields = line.split()
            if len(fields) < 4:
                continue
            name = fields[1].split("@")[0]
            addr = fields[3]
            oper_raw = "unknown"
            try:
                oper_raw = Path(f"/sys/class/net/{name}/operstate").read_text().strip()
            except OSError:
                pass
            interfaces.append(
                {"name": name, "addr": addr, "state": ifaces.link_state(name, oper_raw)}
            )
            seen.add(name)
    except (OSError, HelperError):
        pass

    route = run(["ip", "-4", "route", "show", "default"], timeout=10).stdout.strip()

    wg_peers = 0
    last_handshake = 0
    wg_samples: list[dict] = []
    wg_log_state = _wg_state_for_log()
    try:
        wg_names = [item["name"] for item in config().get("wg_interfaces") or []]
    except Exception:  # noqa: BLE001
        wg_names = ["wg0"]
    if not wg_names:
        wg_names = ["wg0"]
    for wg_name in wg_names:
        dump = run(["wg", "show", wg_name, "dump"], timeout=10)
        if dump.returncode != 0:
            continue
        wg_samples.extend(_wg_samples_from_dump(wg_name, dump.stdout, wg_log_state))
        for line in dump.stdout.splitlines()[1:]:
            fields = line.split("\t")
            if len(fields) >= 5:
                wg_peers += 1
                try:
                    last_handshake = max(last_handshake, int(fields[4]) if fields[4].isdigit() else 0)
                except ValueError:
                    pass
    try:
        oc_running, oc_available, oc_sessions = _ocserv_log_samples()
    except Exception:  # noqa: BLE001 - status must stay available
        oc_running, oc_available, oc_sessions = True, False, []
    oc_clients = len(oc_sessions) if oc_running and oc_available else (0 if not oc_running else None)
    try:
        ovpn_clients = len(_openvpn_sessions(ovpnmod.USER_SOCKET))
    except Exception:  # noqa: BLE001 - status must stay available
        ovpn_clients = 0
    try:
        with _vpn_log_lock():
            vpn_state = _load_vpn_log()
            emitted: list[dict] = []
            changed = vpnlogmod.record_wireguard_snapshot(
                vpn_state, wg_samples, emitted=emitted
            )
            changed = (
                vpnlogmod.record_openconnect_snapshot(
                    vpn_state,
                    oc_sessions,
                    running=oc_running,
                    available=oc_available,
                    emitted=emitted,
                )
                or changed
            )
            if changed:
                _persist_vpn_log(vpn_state, True, emitted)
    except Exception:  # noqa: BLE001
        pass

    rules_count = 0
    rules_mtime = 0
    try:
        rules_mtime = int(SURICATA_RULES.stat().st_mtime)
        with open(SURICATA_RULES, "rb") as handle:
            rules_count = sum(1 for _ in handle)
    except OSError:
        pass

    version = ""
    ver = run(["suricata", "-V"], timeout=15)
    if ver.returncode == 0:
        version = (ver.stdout or ver.stderr).strip()

    uptime = 0.0
    try:
        uptime = float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError):
        pass
    try:
        load = [round(x, 2) for x in os.getloadavg()]
    except OSError:
        load = [0, 0, 0]
    try:
        sur_state = _load_suricata_state()
    except HelperError:
        sur_state = surmod.default_state()

    return {
        "hostname": os.uname().nodename,
        "kernel": os.uname().release,
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "uptime_s": int(uptime),
        "load": load,
        "mem": {
            "total": mem_total,
            "used": max(0, mem_total - mem_avail),
            "percent": round(100 * (mem_total - mem_avail) / mem_total) if mem_total else 0,
        },
        "disk": {
            "total": disk.total,
            "used": disk.used,
            "percent": round(100 * disk.used / disk.total) if disk.total else 0,
        },
        "interfaces": interfaces,
        "default_route": route,
        "services": {unit: service_state(unit) for unit in sorted(UNITS)},
        "wireguard": {"peers": wg_peers, "last_handshake": last_handshake},
        "openconnect": {"clients": oc_clients},
        "openvpn": {"clients": ovpn_clients},
        "suricata": {
            "version": version,
            "rules": rules_count,
            "rules_mtime": rules_mtime,
            "mode": sur_state["mode"],
            "ids_interface": sur_state["ids_interface"],
            "custom_rules": len(sur_state["rules"]),
            "custom_enabled": sum(
                1 for rule in sur_state["rules"] if rule.get("enabled", True)
            ),
            "disabled_sids": len(sur_state.get("disabled_sids") or []),
        },
        "config": cfg,
    }


def logs(unit: str, lines: int = 200, query: str = "", source: str = "unit") -> str:
    source = str(source or "unit").strip().lower()
    if source not in ("unit", "journal", "syslog"):
        raise HelperError("Unbekannte Log-Quelle")
    if source == "unit" and unit not in UNITS:
        raise HelperError("Unbekannte Unit")
    try:
        lines = int(lines)
    except (TypeError, ValueError):
        lines = 200
    lines = max(10, min(lines, 2000))
    query = str(query or "").strip()
    if len(query) > 300:
        return "Filter-Ausdruck ist zu lang (max. 300 Zeichen)"
    pattern = None
    if query:
        try:
            pattern = re.compile(query)
        except re.error as exc:
            return f"Ungueltiger Filter-Ausdruck: {exc}"
    if source == "syslog":
        path = Path("/var/log/syslog")
        try:
            with open(path, "rb") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                handle.seek(max(0, size - 4 * 1024 * 1024))
                text = handle.read().decode("utf-8", "replace")
        except OSError as exc:
            return f"Syslog {path} nicht lesbar: {exc}"
        entries = text.splitlines()
        if pattern is not None:
            ci = re.compile(pattern.pattern, re.IGNORECASE)
            entries = [line for line in entries if ci.search(line)]
        return "\n".join(entries[-lines:])
    cmd = ["journalctl"]
    if source == "unit":
        cmd += ["-u", unit]
    cmd += ["-n", str(lines), "--no-pager", "-o", "short-iso"]
    if query:
        cmd += [f"--grep={pattern.pattern}", "--case-sensitive=no"]
    proc = run(cmd, timeout=30)
    if proc.returncode != 0 and not proc.stdout.strip():
        return proc.stderr.strip() or "journalctl fehlgeschlagen"
    return proc.stdout or proc.stderr


def block_log(limit: int = 1000) -> dict:
    limit = max(10, min(int(limit), blocklogmod.MAX_DEFAULT_ENTRIES))
    proc = run(
        ["journalctl", "-k", "-n", "4000", "--no-pager", "-o", "short-iso"],
        timeout=30,
    )
    if proc.returncode != 0 and not proc.stdout.strip():
        return {
            "ok": False,
            "error": proc.stderr.strip() or "journalctl -k fehlgeschlagen",
        }
    entries = blocklogmod.parse_journal(proc.stdout, max_entries=limit)
    try:
        raw_events = _eve_tail_events(min(limit, 500), event_type="alert", skip_stats=True)
        alerts = [
            record
            for record in (surmod.eve_alert_record(event) for event in raw_events)
            if record is not None
        ]
        alerts = surmod.resolve_alert_interfaces(alerts, _eve_interfaces())
        for record in alerts:
            entry = blocklogmod.suricata_block_entry(record)
            if entry is not None:
                entries.append(entry)
    except Exception:  # noqa: BLE001 - Block-Log must work even without EVE/state
        pass
    entries.sort(key=lambda item: str(item.get("time") or ""), reverse=True)
    entries = entries[:limit]
    return {
        "ok": True,
        "entries": entries,
        "count": len(entries),
        "source": "journalctl -k + suricata eve.json",
    }


def gui_restart() -> dict:
    scheduled = _restart_scutarius_detached(f"gui-{secrets.token_hex(4)}", 2)
    if not scheduled:
        return {"ok": False, "error": "WebGUI-Neustart konnte nicht geplant werden"}
    return {"ok": True, "scheduled": True}


# --------------------------------------------------------------------------
# system updates (GitHub main branch)
# --------------------------------------------------------------------------
def _write_update_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o755)
    except OSError:
        pass
    write_file(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n", 0o644)


def _update_unit_active(unit: str) -> bool:
    if not unit:
        return False
    proc = run(["systemctl", "is-active", unit], timeout=10)
    return proc.stdout.strip() in ("active", "activating")


def _update_log_tail(max_bytes: int = 16000) -> str:
    try:
        with open(updatermod.LOG_FILE, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - max_bytes))
            return handle.read().decode("utf-8", "replace")
    except OSError:
        return ""


def _os_update_log_tail(max_bytes: int = 16000) -> str:
    try:
        with open(osumod.LOG_FILE, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - max_bytes))
            return handle.read().decode("utf-8", "replace")
    except OSError:
        return ""


def _update_job_active(status_file: Path) -> bool:
    try:
        status = read_json(status_file, {})
    except HelperError:
        return False
    return (
        isinstance(status, dict)
        and status.get("state") == "running"
        and _update_unit_active(str(status.get("unit") or ""))
    )


def update_check() -> dict:
    current = appconfig.PRODUCT_VERSION
    result = updatermod.check_for_update(current, timeout=20)
    try:
        _write_update_json(updatermod.CHECK_FILE, result)
    except OSError as exc:
        return {"ok": False, "error": f"Update-Pruefung konnte nicht gespeichert werden: {exc}"}
    return {"ok": True, **result}


def update_status() -> dict:
    current = appconfig.PRODUCT_VERSION
    try:
        check = read_json(updatermod.CHECK_FILE, {})
    except HelperError:
        check = {}
    if not isinstance(check, dict):
        check = {}
    try:
        status = read_json(updatermod.STATUS_FILE, {})
    except HelperError:
        status = {}
    if not isinstance(status, dict):
        status = {}
    if status.get("state") == "running":
        unit = str(status.get("unit") or "")
        started = int(status.get("started_at") or 0)
        if not _update_unit_active(unit) and time.time() - started > 8:
            status.update(
                state="failed",
                finished_at=int(time.time()),
                exit_code=-1,
                error="Update-Prozess nicht mehr aktiv (Log pruefen)",
            )
            try:
                _write_update_json(updatermod.STATUS_FILE, status)
            except OSError:
                pass
    available = False
    if check.get("latest") and not check.get("error"):
        try:
            available = updatermod.is_newer(str(check.get("latest")), current)
        except updatermod.UpdateError:
            available = False
    check = {
        **check,
        "current": current,
        "update_available": available,
    }
    return {
        "ok": True,
        "current": current,
        "check": check,
        "status": status,
        "running": status.get("state") == "running",
        "update_available": available,
        "log_tail": _update_log_tail() if status else "",
    }


def update_install(expected_version: str = "") -> dict:
    if not shutil.which("systemd-run"):
        return {"ok": False, "error": "systemd-run nicht gefunden"}
    current = appconfig.PRODUCT_VERSION
    try:
        old_status = read_json(updatermod.STATUS_FILE, {})
    except HelperError:
        old_status = {}
    if (
        isinstance(old_status, dict)
        and old_status.get("state") == "running"
        and _update_unit_active(str(old_status.get("unit") or ""))
    ):
        return {"ok": False, "error": "Update laeuft bereits"}
    if _update_job_active(osumod.STATUS_FILE):
        return {"ok": False, "error": "Ubuntu-Update laeuft bereits"}
    try:
        latest = updatermod.fetch_latest(timeout=20)
    except updatermod.UpdateError as exc:
        return {"ok": False, "error": str(exc)}
    if not updatermod.is_newer(latest, current):
        return {
            "ok": False,
            "error": f"Keine neuere Version verfuegbar (installiert {current}, remote {latest})",
        }
    expected = str(expected_version or "").strip()
    if expected:
        try:
            if updatermod.parse_version(expected) != updatermod.parse_version(latest):
                return {
                    "ok": False,
                    "error": (
                        f"Remote-Version hat sich geaendert ({expected} -> {latest}) - "
                        "bitte erneut nach Updates suchen"
                    ),
                }
        except updatermod.UpdateError:
            return {"ok": False, "error": "Ungueltige erwartete Version"}
    try:
        downloaded = updatermod.download_and_extract(updatermod.SOURCE_DIR)
    except updatermod.UpdateError as exc:
        return {"ok": False, "error": str(exc)}
    target = str(downloaded.get("version") or "")
    if target != latest:
        shutil.rmtree(updatermod.SOURCE_DIR, ignore_errors=True)
        return {
            "ok": False,
            "error": f"Archiv-Version {target} passt nicht zur Remote-Version {latest}",
        }
    token = secrets.token_hex(12)
    unit = f"scutarius-update-{token[:10]}"
    now = int(time.time())
    status = {
        "state": "running",
        "token": token,
        "unit": unit,
        "from_version": current,
        "target_version": latest,
        "installed_version": "",
        "started_at": now,
        "finished_at": 0,
        "exit_code": None,
        "error": "",
        "source_dir": str(updatermod.SOURCE_DIR),
        "log_path": str(updatermod.LOG_FILE),
    }
    try:
        updatermod.LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(updatermod.LOG_FILE, "w", encoding="utf-8") as handle:
            handle.write(
                f"Scutarius update {current} -> {latest} started at {now}\n"
            )
        os.chmod(updatermod.LOG_FILE, 0o644)
        _write_update_json(updatermod.STATUS_FILE, status)
    except OSError as exc:
        shutil.rmtree(updatermod.SOURCE_DIR, ignore_errors=True)
        return {"ok": False, "error": f"Update-Status/Log nicht schreibbar: {exc}"}
    proc = run(
        [
            "systemd-run",
            f"--unit={unit}",
            "--collect",
            "--description=Scutarius update",
            "--property=TimeoutStartSec=infinity",
            "/usr/local/sbin/scutarius-root",
            "update-run",
            token,
        ],
        timeout=30,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()[:500] or "systemd-run fehlgeschlagen"
        status.update(
            state="failed",
            finished_at=int(time.time()),
            exit_code=-1,
            error=detail,
        )
        try:
            _write_update_json(updatermod.STATUS_FILE, status)
        except OSError:
            pass
        shutil.rmtree(updatermod.SOURCE_DIR, ignore_errors=True)
        return {"ok": False, "error": detail}
    try:
        _write_update_json(
            updatermod.CHECK_FILE,
            {
                "checked_at": now,
                "current": current,
                "latest": latest,
                "update_available": True,
                "error": "",
            },
        )
    except OSError:
        pass
    return {
        "ok": True,
        "state": "running",
        "from_version": current,
        "target_version": latest,
        "unit": unit,
        "started_at": now,
    }


def update_run(token: str) -> dict:
    try:
        status = read_json(updatermod.STATUS_FILE, {})
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    if (
        not isinstance(status, dict)
        or not token
        or not hmac.compare_digest(str(status.get("token") or ""), str(token))
    ):
        return {"ok": False, "error": "Ungueltiger Update-Token"}
    source = Path(str(status.get("source_dir") or updatermod.SOURCE_DIR))
    log_path = Path(str(status.get("log_path") or updatermod.LOG_FILE))
    error = ""
    exit_code = 1
    if not (source / "provision" / "install.sh").is_file():
        error = "Update-Quellverzeichnis unvollstaendig"
    else:
        env = dict(
            os.environ,
            PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            LANG="C.UTF-8",
            DEBIAN_FRONTEND="noninteractive",
        )
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(log_path, "wb") as handle:
                proc = subprocess.run(
                    ["bash", str(source / "provision" / "install.sh"), "--update"],
                    cwd=str(source),
                    stdout=handle,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    timeout=3600,
                    env=env,
                    check=False,
                )
            exit_code = proc.returncode
            if exit_code != 0:
                error = f"install.sh --update exit {exit_code}"
        except subprocess.TimeoutExpired:
            exit_code = 124
            error = "Update-Zeitlimit (3600s) ueberschritten"
        except OSError as exc:
            error = f"Update-Ausfuehrung fehlgeschlagen: {exc}"
    installed = ""
    try:
        installed = updatermod.extract_version_from_config(
            Path("/opt/scutarius/app/config.py").read_text(encoding="utf-8", errors="replace")
        )
    except (OSError, updatermod.UpdateError):
        installed = ""
    if exit_code == 0 and status.get("target_version") and installed:
        try:
            if updatermod.parse_version(installed) != updatermod.parse_version(
                str(status.get("target_version"))
            ):
                exit_code = 1
                error = (
                    f"Installierte Version {installed} weicht von Zielversion "
                    f"{status.get('target_version')} ab"
                )
        except updatermod.UpdateError:
            pass
    status.update(
        state="success" if exit_code == 0 else "failed",
        finished_at=int(time.time()),
        exit_code=exit_code,
        error=error,
        installed_version=installed,
    )
    try:
        _write_update_json(updatermod.STATUS_FILE, status)
    except OSError:
        pass
    shutil.rmtree(source, ignore_errors=True)
    return {
        "ok": exit_code == 0,
        "state": status["state"],
        "error": error,
        "installed_version": installed,
        "exit_code": exit_code,
    }


# --------------------------------------------------------------------------
# Ubuntu/Debian OS updates (apt-get update + dist-upgrade)
# --------------------------------------------------------------------------
OS_UPDATE_ENV = [
    "env",
    "LC_ALL=C",
    "DEBIAN_FRONTEND=noninteractive",
    "NEEDRESTART_MODE=l",
    "APT_LISTCHANGES_FRONTEND=none",
]


def _os_update_apt_upgradable() -> list[dict]:
    proc = run(
        ["env", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive", "apt", "list", "--upgradable"],
        timeout=60,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()[:500]
        raise HelperError(detail or f"apt list --upgradable exit {proc.returncode}")
    return osumod.parse_upgradable(proc.stdout)


def os_update_status() -> dict:
    try:
        check = read_json(osumod.CHECK_FILE, {})
    except HelperError:
        check = {}
    if not isinstance(check, dict):
        check = {}
    try:
        status = read_json(osumod.STATUS_FILE, {})
    except HelperError:
        status = {}
    if not isinstance(status, dict):
        status = {}
    if status.get("state") == "running":
        unit = str(status.get("unit") or "")
        started = int(status.get("started_at") or 0)
        if not _update_unit_active(unit) and time.time() - started > 8:
            status.update(
                state="failed",
                finished_at=int(time.time()),
                exit_code=-1,
                error="Update-Prozess nicht mehr aktiv (Log pruefen)",
            )
            try:
                _write_update_json(osumod.STATUS_FILE, status)
            except OSError:
                pass
    check = {
        "checked_at": 0,
        "count": 0,
        "security_count": 0,
        "packages": [],
        "truncated": False,
        "error": "",
        **check,
    }
    return {
        "ok": True,
        "os_name": osumod.os_pretty_name(),
        "auto_upgrades": osumod.auto_upgrades_enabled(),
        "reboot_required": osumod.reboot_required(),
        "check": check,
        "status": status,
        "running": status.get("state") == "running",
        "update_available": int(check.get("count") or 0) > 0
        and not bool(check.get("error")),
        "log_tail": _os_update_log_tail() if status else "",
    }


def os_update_check() -> dict:
    if _update_job_active(updatermod.STATUS_FILE) or _update_job_active(osumod.STATUS_FILE):
        return {"ok": False, "error": "Update laeuft bereits"}
    proc = run(
        OS_UPDATE_ENV
        + [
            "apt-get",
            "-o",
            "DPkg::Lock::Timeout=120",
            "-o",
            "Acquire::Languages=none",
            "-o",
            "Acquire::http::Timeout=30",
            "-o",
            "Acquire::https::Timeout=30",
            "-o",
            "Acquire::Retries=1",
            "update",
            "-qq",
        ],
        timeout=240,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()[:500] or f"apt-get update exit {proc.returncode}"
        check = osumod.build_check([], error=detail)
    else:
        try:
            packages = _os_update_apt_upgradable()
            check = osumod.build_check(packages)
        except HelperError as exc:
            check = osumod.build_check([], error=str(exc))
    try:
        _write_update_json(osumod.CHECK_FILE, check)
    except OSError as exc:
        return {"ok": False, "error": f"Ubuntu-Update-Pruefung konnte nicht gespeichert werden: {exc}"}
    return {"ok": True, **check}


def os_update_install() -> dict:
    if not shutil.which("systemd-run"):
        return {"ok": False, "error": "systemd-run nicht gefunden"}
    if _update_job_active(osumod.STATUS_FILE):
        return {"ok": False, "error": "Ubuntu-Update laeuft bereits"}
    if _update_job_active(updatermod.STATUS_FILE):
        return {"ok": False, "error": "Software-Update laeuft bereits"}
    try:
        check = read_json(osumod.CHECK_FILE, {})
    except HelperError:
        check = {}
    if not isinstance(check, dict):
        check = {}
    count = int(check.get("count") or 0) if not check.get("error") else 0
    if count <= 0:
        return {
            "ok": False,
            "error": "Keine Ubuntu-Updates verfuegbar - bitte zuerst nach Updates suchen",
        }
    token = secrets.token_hex(12)
    unit = f"scutarius-osupdate-{token[:10]}"
    now = int(time.time())
    status = {
        "state": "running",
        "token": token,
        "unit": unit,
        "started_at": now,
        "finished_at": 0,
        "exit_code": None,
        "error": "",
        "target_count": count,
        "target_security_count": int(check.get("security_count") or 0),
        "log_path": str(osumod.LOG_FILE),
    }
    try:
        osumod.LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(osumod.LOG_FILE, "w", encoding="utf-8") as handle:
            handle.write(
                f"Ubuntu update started at {now} ({count} packages, "
                f"{status['target_security_count']} security)\n"
            )
        os.chmod(osumod.LOG_FILE, 0o644)
        _write_update_json(osumod.STATUS_FILE, status)
    except OSError as exc:
        return {"ok": False, "error": f"Ubuntu-Update-Status/Log nicht schreibbar: {exc}"}
    proc = run(
        [
            "systemd-run",
            f"--unit={unit}",
            "--collect",
            "--description=Scutarius Ubuntu update",
            "--property=TimeoutStartSec=infinity",
            "/usr/local/sbin/scutarius-root",
            "os-update-run",
            token,
        ],
        timeout=30,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()[:500] or "systemd-run fehlgeschlagen"
        status.update(
            state="failed",
            finished_at=int(time.time()),
            exit_code=-1,
            error=detail,
        )
        try:
            _write_update_json(osumod.STATUS_FILE, status)
        except OSError:
            pass
        return {"ok": False, "error": detail}
    return {
        "ok": True,
        "state": "running",
        "unit": unit,
        "started_at": now,
        "package_count": count,
        "security_count": status["target_security_count"],
    }


def os_update_run(token: str) -> dict:
    try:
        status = read_json(osumod.STATUS_FILE, {})
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    if (
        not isinstance(status, dict)
        or not token
        or not hmac.compare_digest(str(status.get("token") or ""), str(token))
    ):
        return {"ok": False, "error": "Ungueltiger Update-Token"}
    log_path = Path(str(status.get("log_path") or osumod.LOG_FILE))
    env = dict(
        os.environ,
        PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        LANG="C.UTF-8",
        LC_ALL="C.UTF-8",
        DEBIAN_FRONTEND="noninteractive",
        NEEDRESTART_MODE="l",
        APT_LISTCHANGES_FRONTEND="none",
    )
    commands: list[tuple[str, list[str]]] = [
        (
            "apt-get update",
            [
                "apt-get",
                "-o",
                "DPkg::Lock::Timeout=180",
                "-o",
                "Acquire::Languages=none",
                "-o",
                "Acquire::http::Timeout=30",
                "-o",
                "Acquire::https::Timeout=30",
                "-o",
                "Acquire::Retries=1",
                "update",
                "-qq",
            ],
        ),
        (
            "apt-get dist-upgrade",
            [
                "apt-get",
                "-y",
                "-o",
                "DPkg::Lock::Timeout=180",
                "-o",
                "Dpkg::Options::=--force-confdef",
                "-o",
                "Dpkg::Options::=--force-confold",
                "-o",
                "Acquire::Languages=none",
                "dist-upgrade",
            ],
        ),
    ]
    error = ""
    exit_code = 1
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(log_path, "ab") as handle:
            for label, cmd in commands:
                handle.write(f"\n$ {label}\n".encode("utf-8"))
                handle.flush()
                try:
                    proc = subprocess.run(
                        cmd,
                        stdout=handle,
                        stderr=subprocess.STDOUT,
                        stdin=subprocess.DEVNULL,
                        timeout=3600,
                        env=env,
                        check=False,
                    )
                except subprocess.TimeoutExpired:
                    exit_code = 124
                    error = "Ubuntu-Update-Zeitlimit (3600s) ueberschritten"
                    break
                except OSError as exc:
                    exit_code = 1
                    error = f"Ubuntu-Update-Ausfuehrung fehlgeschlagen: {exc}"
                    break
                exit_code = proc.returncode
                if exit_code != 0:
                    error = f"{label} exit {exit_code}"
                    break
    except OSError as exc:
        exit_code = 1
        error = f"Ubuntu-Update-Log nicht schreibbar: {exc}"
    remaining_packages: list[dict] | None = None
    try:
        remaining_packages = _os_update_apt_upgradable()
        try:
            _write_update_json(osumod.CHECK_FILE, osumod.build_check(remaining_packages))
        except OSError:
            pass
    except Exception:  # noqa: BLE001 - keep the install result even if listing fails
        remaining_packages = None
    reboot_required = osumod.reboot_required()
    status.update(
        state="success" if exit_code == 0 else "failed",
        finished_at=int(time.time()),
        exit_code=exit_code,
        error=error,
        reboot_required=reboot_required,
    )
    if remaining_packages is not None:
        status["remaining_count"] = len(remaining_packages)
    try:
        _write_update_json(osumod.STATUS_FILE, status)
    except OSError:
        pass
    try:
        with open(log_path, "a", encoding="utf-8") as handle:
            handle.write(
                f"\n=== finished state={status['state']} exit={exit_code} "
                f"remaining={len(remaining_packages) if remaining_packages is not None else '?'} "
                f"reboot_required={reboot_required} ===\n"
            )
    except OSError:
        pass
    return {
        "ok": exit_code == 0,
        "state": status["state"],
        "error": error,
        "exit_code": exit_code,
        "reboot_required": reboot_required,
    }



# --------------------------------------------------------------------------
# OpenVPN User-VPN and Site-to-Site
# --------------------------------------------------------------------------
def _state_owner() -> tuple[int, int]:
    """Owner for state files shared with the scutarius web process."""
    try:
        pw = pwd.getpwnam("scutarius")
    except KeyError:
        return os.getuid(), os.getgid()
    try:
        gid = grp.getgrnam("scutarius").gr_gid
    except KeyError:
        gid = pw.pw_gid
    return pw.pw_uid, gid


def _write_state_text(path: Path, text: str, mode: int = 0o600) -> None:
    """Atomic state write preserving the existing owner (fallback scutarius)."""
    try:
        st = path.stat()
        uid, gid = st.st_uid, st.st_gid
    except OSError:
        uid, gid = _state_owner()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".tmp-scutarius-", suffix=".json"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, mode)
        try:
            os.chown(tmp_name, uid, gid)
        except OSError:
            pass
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _write_state_json(path: Path, data: object, mode: int = 0o600) -> None:
    payload = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    _write_state_text(path, payload, mode)


def _load_openvpn_settings() -> dict:
    raw = read_json(OPENVPN_FILE, None)
    if raw is None:
        settings = ovpnmod.normalize_settings({})
        _write_state_json(OPENVPN_FILE, settings)
        return settings
    try:
        return ovpnmod.normalize_settings(raw)
    except ovpnmod.OpenVpnError as exc:
        raise HelperError(f"openvpn.json ungueltig: {exc}") from exc


def _save_openvpn_settings(settings: dict) -> None:
    normalized = ovpnmod.normalize_settings(settings)
    _write_state_json(OPENVPN_FILE, normalized)


def _load_openvpn_users() -> dict:
    raw = read_json(OPENVPN_USERS_FILE, None)
    return ovpnmod.normalize_users_state(raw)


def _save_openvpn_users(state: dict) -> None:
    _write_state_json(OPENVPN_USERS_FILE, ovpnmod.normalize_users_state(state))


def _load_openvpn_s2s() -> dict:
    raw = read_json(OPENVPN_S2S_FILE, None)
    try:
        return ovpnmod.normalize_s2s_state(raw)
    except ovpnmod.OpenVpnError as exc:
        raise HelperError(f"openvpn-s2s.json ungueltig: {exc}") from exc


def _save_openvpn_s2s(state: dict) -> None:
    normalized = ovpnmod.normalize_s2s_state(state)
    _write_state_json(OPENVPN_S2S_FILE, normalized)


def _write_root_file(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    write_file(path, text, mode)
    try:
        shutil.chown(path, "root", "root")
    except (OSError, LookupError):
        pass


def _write_root_file_if_changed(path: Path, text: str, mode: int = 0o600) -> bool:
    try:
        if path.is_file() and path.read_text(encoding="utf-8") == text:
            return False
    except OSError:
        pass
    _write_root_file(path, text, mode)
    return True


def _sync_root_dir(directory: Path, files: dict[str, str]) -> None:
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(directory, 0o700)
        shutil.chown(directory, "root", "root")
    except (OSError, LookupError):
        pass
    for entry in directory.iterdir():
        if not entry.is_file():
            continue
        if entry.name.startswith("."):
            entry.unlink(missing_ok=True)
            continue
        if entry.name not in files:
            entry.unlink(missing_ok=True)
    for name, text in files.items():
        _write_root_file_if_changed(directory / name, text, 0o600)


def _ensure_openvpn_dirs() -> None:
    for directory in (
        OPENVPN_DIR,
        ovpnmod.CCD_DIR,
        ovpnmod.CCD_USER_DIR,
        ovpnmod.PEERS_DIR,
        ovpnmod.CLIENTS_DIR,
    ):
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(directory, 0o700)
            shutil.chown(directory, "root", "root")
        except (OSError, LookupError):
            pass


def _openssl_run(args: list[str], timeout: int = 60) -> None:
    proc = run(["openssl", *args], timeout=timeout)
    if proc.returncode != 0:
        raise HelperError("openssl: " + (proc.stderr.strip() or proc.stdout.strip())[:500])


def _ensure_openvpn_pki() -> dict:
    _ensure_openvpn_dirs()
    ca_key = ovpnmod.CA_KEY
    ca_crt = ovpnmod.CA_CERT
    if not (ca_key.is_file() and ca_crt.is_file()):
        _openssl_run(
            [
                "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-days", "3650", "-nodes",
                "-keyout", str(ca_key), "-out", str(ca_crt),
                "-subj", "/CN=Scutarius OpenVPN CA",
            ]
        )

    def ensure_server(name: str, cn: str) -> None:
        key = OPENVPN_DIR / f"{name}.key"
        crt = OPENVPN_DIR / f"{name}.crt"
        if key.is_file() and crt.is_file():
            return
        csr = OPENVPN_DIR / f"{name}.csr"
        _openssl_run(
            [
                "req", "-new", "-newkey", "rsa:3072", "-nodes", "-sha256",
                "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={cn}",
            ]
        )
        ext = OPENVPN_DIR / f"{name}.ext"
        ext.write_text(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n",
            encoding="utf-8",
        )
        _openssl_run(
            [
                "x509", "-req", "-in", str(csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
                "-CAcreateserial", "-out", str(crt), "-days", "1825", "-sha256", "-extfile", str(ext),
            ]
        )
        csr.unlink(missing_ok=True)
        ext.unlink(missing_ok=True)

    ensure_server("server", "fw01")
    ensure_server("server-s2s", "scutarius-s2s")
    dh = ovpnmod.DH_PEM
    if not dh.is_file() or dh.stat().st_size < 100:
        _openssl_run(["dhparam", "-out", str(dh), "2048"], timeout=180)
    tls_key = ovpnmod.TLS_CRYPT
    if not tls_key.is_file() or tls_key.stat().st_size < 100:
        proc = run([str(OPENVPN_DAEMON), "--genkey", "secret", str(tls_key)], timeout=30)
        if proc.returncode != 0 or not tls_key.is_file():
            proc = run([str(OPENVPN_DAEMON), "--genkey", "--secret", str(tls_key)], timeout=30)
        if proc.returncode != 0 or not tls_key.is_file():
            raise HelperError(
                "openvpn --genkey secret fehlgeschlagen: "
                + (proc.stderr.strip() or proc.stdout.strip())[:300]
            )
    for path in (ca_key, ovpnmod.SERVER_KEY, ovpnmod.S2S_SERVER_KEY, dh, tls_key):
        if path.is_file():
            try:
                os.chmod(path, 0o600)
                shutil.chown(path, "root", "root")
            except (OSError, LookupError):
                pass
    for path in (ca_crt, ovpnmod.SERVER_CERT, ovpnmod.S2S_SERVER_CERT):
        if path.is_file():
            try:
                os.chmod(path, 0o644)
                shutil.chown(path, "root", "root")
            except (OSError, LookupError):
                pass
    return {
        "ca_crt": ca_crt.read_text(encoding="utf-8"),
        "tls_crypt": tls_key.read_text(encoding="utf-8") if tls_key.is_file() else "",
    }


def _ensure_openvpn_peer_cert(peer_id: str) -> tuple[Path, Path]:
    if not re.fullmatch(r"[a-f0-9]{12}", str(peer_id or "")):
        raise HelperError("Ungueltige Peer-ID")
    _ensure_openvpn_pki()
    key = ovpnmod.PEERS_DIR / f"{peer_id}.key"
    crt = ovpnmod.PEERS_DIR / f"{peer_id}.crt"
    if key.is_file() and crt.is_file():
        return crt, key
    csr = ovpnmod.PEERS_DIR / f"{peer_id}.csr"
    _openssl_run(
        [
            "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={peer_id}",
        ]
    )
    ext = ovpnmod.PEERS_DIR / f"{peer_id}.ext"
    ext.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=clientAuth\n",
        encoding="utf-8",
    )
    _openssl_run(
        [
            "x509", "-req", "-in", str(csr), "-CA", str(ovpnmod.CA_CERT),
            "-CAkey", str(ovpnmod.CA_KEY), "-CAcreateserial", "-out", str(crt),
            "-days", "1825", "-sha256", "-extfile", str(ext),
        ]
    )
    csr.unlink(missing_ok=True)
    ext.unlink(missing_ok=True)
    try:
        os.chmod(key, 0o600)
        os.chmod(crt, 0o644)
        shutil.chown(key, "root", "root")
        shutil.chown(crt, "root", "root")
    except (OSError, LookupError):
        pass
    return crt, key


def _openvpn_public_host(settings: dict, section: str) -> str:
    value = str((settings.get(section) or {}).get("public_host") or "").strip()
    if value:
        return value
    raw_cfg = read_json(CONFIG_FILE, {})
    cfg = config()
    host = str(
        raw_cfg.get("fqdn")
        or raw_cfg.get("hostname")
        or cfg.get("lan_ip")
        or "127.0.0.1"
    ).strip()
    host = re.sub(r"[^A-Za-z0-9._:-]", "", host)
    return host or "127.0.0.1"


def _openvpn_disconnect_quiet(username: str) -> None:
    if not username:
        return
    try:
        if ovpnmod.USER_SOCKET.exists():
            _openvpn_mgmt(ovpnmod.USER_SOCKET, f"kill {username}", timeout=3.0, expect_end=False)
    except Exception:  # noqa: BLE001 - best effort
        pass


def _openvpn_wait_active(unit: str, seconds: float = 8.0) -> bool:
    steps = max(1, int(seconds * 2))
    for _ in range(steps):
        if service_state(unit) == "active":
            return True
        time.sleep(0.5)
    return service_state(unit) == "active"


def _openvpn_service_sync(unit: str, enabled: bool, changed: bool) -> str:
    if not enabled:
        run(["systemctl", "disable", "--now", unit], timeout=40)
        run(["systemctl", "reset-failed", unit], timeout=15)
        return ""
    proc = run(["systemctl", "enable", unit], timeout=30)
    if proc.returncode != 0:
        return (
            f"{unit} nicht aktivierbar: "
            + (proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}")[:250]
        )
    active = service_state(unit) == "active"
    if changed or not active:
        proc = run(["systemctl", "restart" if active else "start", unit], timeout=90)
        if proc.returncode != 0:
            return (
                f"{unit} Start fehlgeschlagen: "
                + (proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}")[:250]
            )
        if not _openvpn_wait_active(unit, 8.0):
            journal = run(
                ["journalctl", "-u", unit, "-n", "8", "--no-pager"], timeout=15
            )
            tail = (journal.stdout or journal.stderr or "").strip()[-400:]
            return f"{unit} startet nicht ({service_state(unit)}): {tail}"
    return ""


def openvpn_apply() -> dict:
    if not OPENVPN_DAEMON.is_file() and not shutil.which("openvpn"):
        return {"ok": False, "error": "openvpn ist nicht installiert"}
    try:
        settings = _load_openvpn_settings()
        users = _load_openvpn_users()
        s2s = _load_openvpn_s2s()
        for name, user in users["users"].items():
            try:
                ovpnmod.validate_user_network(user, settings, users["users"])
            except ovpnmod.OpenVpnError as exc:
                return {"ok": False, "error": f"Benutzer {name}: {exc}"}
        _save_openvpn_settings(settings)
        pki = _ensure_openvpn_pki()
    except (HelperError, OSError, ovpnmod.OpenVpnError) as exc:
        return {"ok": False, "error": str(exc)}

    errors: list[str] = []
    try:
        _write_root_file(ovpnmod.CA_CERT, pki["ca_crt"], 0o644)
        # user-vpn
        user_conf_text = ovpnmod.render_user_server_config(settings, users["users"])
        user_changed = _write_root_file_if_changed(ovpnmod.USER_CONF, user_conf_text, 0o600)
        _sync_root_dir(
            ovpnmod.CCD_USER_DIR,
            ovpnmod.render_user_ccd(settings, users["users"]),
        )
        # s2s server
        s2s_conf_text, s2s_ccd_files = ovpnmod.render_s2s_server_config(settings, s2s)
        s2s_changed = _write_root_file_if_changed(ovpnmod.S2S_SERVER_CONF, s2s_conf_text, 0o600)
        _sync_root_dir(ovpnmod.CCD_DIR, s2s_ccd_files)
        for peer in s2s.get("peers") or []:
            _ensure_openvpn_peer_cert(peer["id"])
        # s2s clients
        client_files: dict[str, str] = {
            client["id"]: ovpnmod.render_s2s_client_config(client)
            for client in s2s.get("clients") or []
        }
        old_client_ids: set[str] = set()
        if ovpnmod.CLIENTS_DIR.is_dir():
            for entry in ovpnmod.CLIENTS_DIR.iterdir():
                if entry.is_file() and entry.name.endswith(".conf"):
                    old_client_ids.add(entry.name[:-5])
        client_changed: dict[str, bool] = {}
        for ident, text in client_files.items():
            client_changed[ident] = _write_root_file_if_changed(
                ovpnmod.CLIENTS_DIR / f"{ident}.conf", text, 0o600
            )
        for entry in list(ovpnmod.CLIENTS_DIR.iterdir()) if ovpnmod.CLIENTS_DIR.is_dir() else []:
            if entry.is_file() and entry.name.endswith(".conf") and entry.name[:-5] not in client_files:
                entry.unlink(missing_ok=True)
    except (HelperError, OSError, ovpnmod.OpenVpnError) as exc:
        return {"ok": False, "error": str(exc)}

    run(["systemctl", "daemon-reload"], timeout=30)
    uv = settings["user_vpn"]
    s2s_cfg = settings["s2s"]
    for unit, enabled, changed in (
        ("scutarius-openvpn-user.service", bool(uv.get("enabled")), user_changed),
        ("scutarius-openvpn-s2s-server.service", bool(s2s_cfg.get("enabled")), s2s_changed),
    ):
        err = _openvpn_service_sync(unit, enabled, changed)
        if err:
            errors.append(err)
    active_client_ids: set[str] = set()
    for client in s2s.get("clients") or []:
        unit = f"scutarius-openvpn-client@{client['id']}.service"
        enabled = bool(client.get("enabled", True))
        err = _openvpn_service_sync(unit, enabled, client_changed.get(client["id"], True))
        if err:
            errors.append(err)
        if enabled:
            active_client_ids.add(client["id"])
    stale_client_ids = old_client_ids - {c["id"] for c in s2s.get("clients") or []}
    # Also stop units whose client was deleted earlier but config already gone.
    proc = run(
        ["systemctl", "list-units", "--all", "--plain", "--no-legend", "scutarius-openvpn-client@*.service"],
        timeout=20,
    )
    for line in proc.stdout.splitlines():
        name = line.split()[0] if line.split() else ""
        if not name.startswith("scutarius-openvpn-client@"):
            continue
        cid = name.split("@", 1)[1].split(".", 1)[0]
        if cid not in active_client_ids:
            stale_client_ids.add(cid)
    for cid in sorted(stale_client_ids):
        unit = f"scutarius-openvpn-client@{cid}.service"
        run(["systemctl", "disable", "--now", unit], timeout=40)
        run(["systemctl", "reset-failed", unit], timeout=15)

    fw_result = apply_firewall()
    if isinstance(fw_result, dict) and fw_result.get("ok") is False:
        errors.append("Firewall: " + str(fw_result.get("error") or "unbekannter Fehler"))
    if not errors:
        home_result = _sync_suricata_home_net()
        if not home_result.get("ok"):
            errors.append(
                "Suricata HOME_NET: "
                + str(home_result.get("error") or "unbekannter Fehler")
            )
    if errors:
        return {"ok": False, "error": "; ".join(errors)}
    return {
        "ok": True,
        "settings": settings,
        "users": len(users["users"]),
        "peers": len(s2s.get("peers") or []),
        "clients": len(s2s.get("clients") or []),
    }


def openvpn_firewall_apply() -> dict:
    return apply_firewall()


def _openvpn_mgmt(
    socket_path: Path,
    command: str,
    timeout: float = 5.0,
    expect_end: bool = True,
) -> str:
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(str(socket_path))
    except OSError as exc:
        raise HelperError(f"OpenVPN-Management nicht erreichbar: {exc}") from exc
    try:
        try:
            sock.settimeout(0.3)
            sock.recv(4096)
        except OSError:
            pass
        sock.settimeout(timeout)
        sock.sendall((command + "\n").encode("utf-8"))
        chunks: list[bytes] = []
        deadline = time.time() + timeout
        while time.time() < deadline:
            remaining = max(0.1, deadline - time.time())
            sock.settimeout(remaining)
            try:
                data = sock.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
            joined = b"".join(chunks).decode("utf-8", "replace")
            if expect_end:
                stripped = joined.rstrip()
                if stripped.endswith("END") or "\nEND\n" in joined or "\nEND" in joined:
                    break
            else:
                if "SUCCESS:" in joined or "ERROR:" in joined:
                    break
        try:
            sock.sendall(b"quit\n")
        except OSError:
            pass
        return b"".join(chunks).decode("utf-8", "replace")
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _parse_openvpn_status(text: str) -> list[dict]:
    headers: list[str] = []
    rows: list[dict] = []
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # OpenVPN 2.6+ uses tabs in management status 3; older builds/real-time
        # notifications used commas. Support both.
        delim = "\t" if "\t" in line else ","
        parts = line.split(delim)
        if parts[0] == "HEADER":
            if len(parts) >= 2 and parts[1] == "CLIENT_LIST":
                headers = parts[1:]
            else:
                headers = []
            continue
        if parts[0] == "CLIENT_LIST" and headers:
            record = dict(zip(headers, parts))
            addr = str(record.get("Real Address") or "").strip()
            addr = re.sub(r"^(?:udp|tcp)[46](?:-server|-client)?:", "", addr)
            if addr.startswith("["):
                remote_ip = addr[1:].split("]", 1)[0]
            elif ":" in addr:
                remote_ip = addr.rsplit(":", 1)[0]
            else:
                remote_ip = addr
            connected_raw = record.get("Connected Since (time_t)", "")
            try:
                connected_ts = int(str(connected_raw).strip())
            except (TypeError, ValueError):
                connected_ts = 0
            rows.append(
                {
                    "id": record.get("Client ID", ""),
                    "username": record.get("Common Name") or record.get("Username") or "",
                    "remote_ip": remote_ip,
                    "vpn_ip": record.get("Virtual Address", ""),
                    "vpn_ip6": record.get("Virtual IPv6 Address", ""),
                    "connected_since": connected_raw,
                    "connected_ts": connected_ts,
                    "bytes_rx": record.get("Bytes Received", "0"),
                    "bytes_tx": record.get("Bytes Sent", "0"),
                }
            )
    return rows


def _openvpn_sessions(socket_path: Path) -> list[dict]:
    if not socket_path.exists():
        return []
    try:
        text = _openvpn_mgmt(socket_path, "status 3", timeout=4.0, expect_end=True)
    except HelperError:
        return []
    return _parse_openvpn_status(text)

def _openvpn_auth_view() -> dict:
    try:
        raw = read_json(OPENVPN_AUTH_STATE_FILE, {})
    except HelperError:
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    now = int(time.time())
    lockouts = []
    for ip, entry in (raw.get("locked") or {}).items():
        if not isinstance(entry, dict):
            continue
        try:
            until = int(entry.get("until") or 0)
        except (TypeError, ValueError):
            continue
        if until > now:
            lockouts.append(
                {
                    "ip": ip,
                    "user": entry.get("user", ""),
                    "attempts": entry.get("attempts", 0),
                    "until": until,
                    "remaining_s": until - now,
                }
            )
    events = [e for e in (raw.get("events") or []) if isinstance(e, dict)][-200:]
    return {"events": events, "lockouts": lockouts}


def openvpn_status() -> dict:
    try:
        settings = _load_openvpn_settings()
        users = _load_openvpn_users()
        s2s = _load_openvpn_s2s()
    except (HelperError, ovpnmod.OpenVpnError) as exc:
        return {"ok": False, "error": str(exc)}
    version = ""
    proc = run([str(OPENVPN_DAEMON), "--version"], timeout=10)
    if proc.returncode == 0 and (proc.stdout or proc.stderr):
        version = (proc.stdout or proc.stderr).splitlines()[0][:120]
    sessions = _openvpn_sessions(ovpnmod.USER_SOCKET)
    s2s_sessions = _openvpn_sessions(ovpnmod.S2S_SOCKET)
    return {
        "ok": True,
        "settings": settings,
        "users": [
            ovpnmod.public_user(u)
            for u in sorted(users["users"].values(), key=lambda x: x["username"].casefold())
        ],
        "s2s": s2s,
        "sessions": sessions,
        "s2s_sessions": s2s_sessions,
        "auth": _openvpn_auth_view(),
        "service": {
            "state": service_state("scutarius-openvpn-user.service"),
            "version": version,
        },
        "s2s_service": {
            "state": service_state("scutarius-openvpn-s2s-server.service"),
        },
    }


def _sync_openvpn_user_ccd(settings: dict, users: dict) -> None:
    _sync_root_dir(
        ovpnmod.CCD_USER_DIR,
        ovpnmod.render_user_ccd(settings, users["users"]),
    )


def openvpn_user_set(payload: str) -> dict:
    try:
        data = _parse_json_payload(payload)
        settings = _load_openvpn_settings()
        state = _load_openvpn_users()
        username = ovpnmod.normalize_username(data.get("username"))
        existing = state["users"].get(username)
        password = str(data.get("password") or "")
        if existing is None and not password:
            return {"ok": False, "error": "Passwort fehlt"}
        if password:
            if len(password) < 8:
                return {"ok": False, "error": "Passwort muss mindestens 8 Zeichen haben"}
            if len(password) > 128:
                return {"ok": False, "error": "Passwort ist zu lang (max. 128 Zeichen)"}
        record = dict(existing or {"username": username, "created_at": int(time.time())})
        if password:
            try:
                record["password_hash"] = ochash.hash_password(password)
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": str(exc)}
        totp_mode = str(data.get("totp_mode") or "keep").strip().lower()
        if totp_mode not in ("keep", "enable", "disable", "regenerate"):
            return {"ok": False, "error": "Ungueltiger TOTP-Modus"}
        if totp_mode in ("enable", "regenerate"):
            record["totp_secret"] = ocmod.generate_totp_secret()
        elif totp_mode == "disable":
            record["totp_secret"] = ""
        record["enabled"] = ovpnmod._bool(data.get("enabled"), True)
        record["static_ip4"] = str(data.get("static_ip4") or "")
        record["static_ip6"] = str(data.get("static_ip6") or "")
        record["desc"] = str(data.get("desc") or "")
        try:
            clean = ovpnmod.normalize_user(record)
            others = {k: v for k, v in state["users"].items() if k != username}
            ovpnmod.validate_user_network(clean, settings, others)
        except ovpnmod.OpenVpnError as exc:
            return {"ok": False, "error": str(exc)}
        was_enabled = bool(existing.get("enabled", True)) if existing else True
        state["users"][username] = clean
        _save_openvpn_users(state)
        try:
            _sync_openvpn_user_ccd(settings, state)
        except OSError as exc:
            return {"ok": False, "error": f"CCD-Datei: {exc}"}
        if existing is not None and (password or (was_enabled and not clean["enabled"])):
            _openvpn_disconnect_quiet(username)
        return {
            "ok": True,
            "user": ovpnmod.public_user(clean),
            "users": [
                ovpnmod.public_user(u)
                for u in sorted(state["users"].values(), key=lambda x: x["username"].casefold())
            ],
        }
    except (HelperError, ovpnmod.OpenVpnError) as exc:
        return {"ok": False, "error": str(exc)}


def openvpn_user_delete(username: str) -> dict:
    try:
        name = ovpnmod.normalize_username(username)
    except ovpnmod.OpenVpnError as exc:
        return {"ok": False, "error": str(exc)}
    state = _load_openvpn_users()
    if name not in state["users"]:
        return {"ok": False, "error": f"Benutzer {name} nicht gefunden"}
    state["users"].pop(name, None)
    _save_openvpn_users(state)
    try:
        settings = _load_openvpn_settings()
        _sync_openvpn_user_ccd(settings, state)
    except (HelperError, OSError):
        pass
    _openvpn_disconnect_quiet(name)
    return {
        "ok": True,
        "users": [
            ovpnmod.public_user(u)
            for u in sorted(state["users"].values(), key=lambda x: x["username"].casefold())
        ],
    }


def openvpn_user_config(payload: str) -> dict:
    try:
        params = _parse_json_payload(payload) if payload else {}
        settings = _load_openvpn_settings()
        pki = _ensure_openvpn_pki()
        host = _openvpn_public_host(settings, "user_vpn")
        if params.get("host"):
            host = ovpnmod._host(params.get("host"), "Host")
        text = ovpnmod.render_user_client_config(settings, host, pki["ca_crt"], pki["tls_crypt"])
        return {"ok": True, "filename": "scutarius-user.ovpn", "config": text}
    except (HelperError, ovpnmod.OpenVpnError) as exc:
        return {"ok": False, "error": str(exc)}


def openvpn_s2s_peer_set(payload: str) -> dict:
    try:
        data = _parse_json_payload(payload)
        state = _load_openvpn_s2s()
        ident = str(data.get("id") or "").strip().lower() or ovpnmod.new_id()
        if not re.fullmatch(r"[a-f0-9]{12}", ident):
            return {"ok": False, "error": "Ungueltige Peer-ID"}
        existing = next((p for p in state["peers"] if p["id"] == ident), None)
        record = {
            "id": ident,
            "name": str(data.get("name") or ""),
            "enabled": ovpnmod._bool(data.get("enabled"), True),
            "remote_networks": data.get("remote_networks") or [],
        }
        if existing:
            state["peers"] = [record if p["id"] == ident else p for p in state["peers"]]
        else:
            state["peers"].append(record)
        clean = ovpnmod.normalize_s2s_state(state)
        _save_openvpn_s2s(clean)
    except (HelperError, ovpnmod.OpenVpnError) as exc:
        return {"ok": False, "error": str(exc)}
    applied = openvpn_apply()
    if not applied.get("ok"):
        return {"ok": False, "error": applied.get("error", "OpenVPN-Apply fehlgeschlagen")}
    return {"ok": True, "id": ident, "s2s": clean}


def openvpn_s2s_peer_delete(peer_id: str) -> dict:
    state = _load_openvpn_s2s()
    ident = str(peer_id or "").strip().lower()
    if not any(p["id"] == ident for p in state["peers"]):
        return {"ok": False, "error": "Peer nicht gefunden"}
    state["peers"] = [p for p in state["peers"] if p["id"] != ident]
    _save_openvpn_s2s(state)
    if re.fullmatch(r"[a-f0-9]{12}", ident):
        for suffix in (".crt", ".key", ".csr", ".ext"):
            try:
                (ovpnmod.PEERS_DIR / f"{ident}{suffix}").unlink(missing_ok=True)
            except OSError:
                pass
    applied = openvpn_apply()
    if not applied.get("ok"):
        return {"ok": False, "error": applied.get("error", "Apply fehlgeschlagen")}
    return {"ok": True}


def openvpn_s2s_client_set(payload: str) -> dict:
    try:
        data = _parse_json_payload(payload)
        state = _load_openvpn_s2s()
        ident = str(data.get("id") or "").strip().lower() or ovpnmod.new_id()
        if not re.fullmatch(r"[a-f0-9]{12}", ident):
            return {"ok": False, "error": "Ungueltige Client-ID"}
        existing = next((c for c in state["clients"] if c["id"] == ident), None)
        record = {
            "id": ident,
            "name": str(data.get("name") or ""),
            "enabled": ovpnmod._bool(data.get("enabled"), True),
            "remote_host": str(data.get("remote_host") or ""),
            "remote_port": data.get("remote_port") or 1194,
            "proto": str(data.get("proto") or "udp"),
            "ca_cert": str(data.get("ca_cert") or ""),
            "client_cert": str(data.get("client_cert") or ""),
            "client_key": str(data.get("client_key") or ""),
            "tls_crypt": str(data.get("tls_crypt") or ""),
            "remote_networks": data.get("remote_networks") or [],
        }
        if existing:
            state["clients"] = [record if c["id"] == ident else c for c in state["clients"]]
        else:
            state["clients"].append(record)
        clean = ovpnmod.normalize_s2s_state(state)
        _save_openvpn_s2s(clean)
    except (HelperError, ovpnmod.OpenVpnError) as exc:
        return {"ok": False, "error": str(exc)}
    applied = openvpn_apply()
    if not applied.get("ok"):
        return {"ok": False, "error": applied.get("error", "Apply fehlgeschlagen")}
    return {"ok": True, "id": ident, "s2s": clean}


def openvpn_s2s_client_delete(client_id: str) -> dict:
    state = _load_openvpn_s2s()
    ident = str(client_id or "").strip().lower()
    if not any(c["id"] == ident for c in state["clients"]):
        return {"ok": False, "error": "Client nicht gefunden"}
    state["clients"] = [c for c in state["clients"] if c["id"] != ident]
    _save_openvpn_s2s(state)
    applied = openvpn_apply()
    if not applied.get("ok"):
        return {"ok": False, "error": applied.get("error", "Apply fehlgeschlagen")}
    return {"ok": True}


def openvpn_peer_config(peer_id: str) -> dict:
    try:
        settings = _load_openvpn_settings()
        s2s = _load_openvpn_s2s()
        peer = next((p for p in s2s["peers"] if p["id"] == str(peer_id)), None)
        if peer is None:
            return {"ok": False, "error": "Peer nicht gefunden"}
        pki = _ensure_openvpn_pki()
        crt, key = _ensure_openvpn_peer_cert(peer["id"])
        host = _openvpn_public_host(settings, "s2s")
        text = ovpnmod.render_peer_client_config(
            settings,
            peer,
            host,
            pki["ca_crt"],
            pki["tls_crypt"],
            crt.read_text(encoding="utf-8"),
            key.read_text(encoding="utf-8"),
        )
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", peer["name"]).strip("_") or peer["id"]
        return {
            "ok": True,
            "filename": f"scutarius-s2s-{safe_name}.ovpn",
            "config": text,
        }
    except (HelperError, OSError, ovpnmod.OpenVpnError) as exc:
        return {"ok": False, "error": str(exc)}


def openvpn_disconnect(username: str) -> dict:
    name = str(username or "").strip()
    if not name:
        return {"ok": False, "error": "Benutzername fehlt"}
    try:
        text = _openvpn_mgmt(
            ovpnmod.USER_SOCKET, f"kill {name}", timeout=4.0, expect_end=False
        )
        if "ERROR:" in text:
            return {"ok": False, "error": text.strip()[-200:]}
        return {"ok": True, "output": text[:200]}
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}


def openvpn_user_totp(username: str) -> dict:
    try:
        name = ovpnmod.normalize_username(username)
        state = _load_openvpn_users()
        user = state["users"].get(name)
        if user is None:
            return {"ok": False, "error": "Benutzer nicht gefunden"}
        return {
            "ok": True,
            "username": name,
            "secret": user.get("totp_secret", ""),
            "enabled": bool(user.get("totp_secret")),
        }
    except (HelperError, ovpnmod.OpenVpnError) as exc:
        return {"ok": False, "error": str(exc)}



def service(unit: str, action: str) -> dict:
    if unit not in UNITS:
        raise HelperError("Unbekannte Unit")
    if action not in SERVICE_ACTIONS:
        raise HelperError("Unbekannte Aktion")
    proc = run(["systemctl", action, unit], timeout=90)
    if proc.returncode != 0:
        return {"ok": False, "error": proc.stderr.strip() or proc.stdout.strip()}
    return {"ok": True}


def nft_ruleset() -> str:
    proc = run(["nft", "list", "ruleset"], timeout=20)
    return proc.stdout or proc.stderr


# --------------------------------------------------------------------------
# routing (FRR) and QoS (tc)
# --------------------------------------------------------------------------
def _known_network_interfaces() -> list[str]:
    names: list[str] = []

    def add(value: object) -> None:
        name = str(value or "").strip().lower()
        if name and name != "lo" and name not in names:
            names.append(name)

    cfg = config()
    # The configured WAN/LAN names are authoritative even on a fresh install
    # before interfaces.json is adopted; keep WAN first so fallbacks pick it.
    add(cfg.get("wan_if"))
    add(cfg.get("lan_if"))
    raw = read_json(INTERFACES_FILE, None)
    state_names: list[str] = []
    if isinstance(raw, dict):
        for item in raw.get("interfaces") or []:
            if isinstance(item, dict) and item.get("name"):
                state_names.append(str(item.get("name")))
    if state_names:
        for name in state_names:
            add(name)
    else:
        try:
            for link in ifaces.inventory():
                if link.get("kind") == "loopback":
                    continue
                add(link.get("name"))
        except Exception:  # noqa: BLE001
            pass
    for item in cfg.get("wg_interfaces") or []:
        add(item.get("name"))
    add("wg0")
    return names


def _load_routing_state() -> tuple[dict, list[str]]:
    names = _known_network_interfaces()
    raw = read_json(ROUTING_FILE, routing.default_routing())
    try:
        return routing.normalize_routing(raw, names), names
    except routing.RoutingError as exc:
        raise HelperError(f"routing.json ungueltig: {exc}") from exc


def _frr_daemons_text(text: str, state: dict) -> str:
    return routing.render_frr_daemons(text, state)


def _unit_enabled(name: str) -> bool:
    return run(["systemctl", "is-enabled", name], timeout=15).returncode == 0


def _wait_unit_inactive(unit: str, timeout: int = 15) -> bool:
    for _ in range(max(1, timeout * 2)):
        if service_state(unit) != "active":
            return True
        time.sleep(0.5)
    return service_state(unit) != "active"


def _write_frr_conf(text: str) -> None:
    write_file(FRR_CONF, text, 0o640)
    try:
        shutil.chown(FRR_CONF, "frr", "frr")
    except (OSError, LookupError) as exc:
        raise HelperError("FRR-Benutzer/Gruppe 'frr' fehlt") from exc


def _ensure_frr_dropin() -> bool:
    """Disable frr.service start-rate limiting: GUI changes may restart
    FRR several times within a few seconds."""
    try:
        if FRR_DROPIN.exists() and FRR_DROPIN.read_text(encoding="utf-8") == FRR_DROPIN_TEXT:
            return False
    except OSError:
        pass
    FRR_DROPIN.parent.mkdir(parents=True, exist_ok=True)
    write_file(FRR_DROPIN, FRR_DROPIN_TEXT, 0o644)
    run(["systemctl", "daemon-reload"], timeout=30)
    run(["systemctl", "reset-failed", "frr"], timeout=15)
    return True


def _restart_frr() -> subprocess.CompletedProcess:
    _ensure_frr_dropin()
    run(["systemctl", "reset-failed", "frr"], timeout=15)
    return run(["systemctl", "restart", "frr"], timeout=90)


def routing_apply() -> dict:
    if not shutil.which("vtysh"):
        return {"ok": False, "error": "FRR/vtysh ist nicht installiert"}
    if not FRR_DAEMONS.exists():
        return {"ok": False, "error": "/etc/frr/daemons fehlt (FRR nicht installiert?)"}
    try:
        state, _ = _load_routing_state()
        text = routing.render_frr(state)
        needed = routing.frr_needed(state)
        required_daemons = routing.frr_required_daemons(state)
    except (HelperError, routing.RoutingError) as exc:
        return {"ok": False, "error": str(exc)}

    candidate = FRR_DIR / "scutarius-candidate.conf"
    try:
        write_file(candidate, text, 0o640)
        shutil.chown(candidate, "frr", "frr")
        check = run(["vtysh", "-C", "-f", str(candidate)], timeout=30)
        if check.returncode != 0:
            message = (check.stderr.strip() or check.stdout.strip())[:1500]
            return {"ok": False, "error": "FRR-Konfiguration ungueltig: " + message}
    except (OSError, LookupError) as exc:
        return {"ok": False, "error": f"FRR-Konfiguration nicht pruefbar: {exc}"}
    finally:
        candidate.unlink(missing_ok=True)

    old_conf = ""
    old_daemons = ""
    try:
        old_conf = FRR_CONF.read_text(encoding="utf-8") if FRR_CONF.exists() else ""
        old_daemons = FRR_DAEMONS.read_text(encoding="utf-8")
    except OSError as exc:
        return {"ok": False, "error": f"FRR-Konfiguration nicht lesbar: {exc}"}
    new_daemons = _frr_daemons_text(old_daemons, state)
    old_active = service_state("frr") == "active"
    old_enabled = _unit_enabled("frr")
    if not needed:
        if (
            text == old_conf
            and new_daemons == old_daemons
            and not old_active
            and not old_enabled
        ):
            return {
                "ok": True,
                "changed": False,
                "needed": False,
                "daemons": [],
                "service": service_state("frr"),
            }
    elif (
        text == old_conf
        and new_daemons == old_daemons
        and old_active
        and old_enabled
    ):
        return {
            "ok": True,
            "changed": False,
            "needed": True,
            "daemons": required_daemons,
            "service": service_state("frr"),
        }

    BACKUP_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup = BACKUP_ROOT / f"routing-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(4)}"
    backup.mkdir(parents=True, mode=0o700)
    if FRR_CONF.exists():
        shutil.copy2(FRR_CONF, backup / "frr.conf")
    shutil.copy2(FRR_DAEMONS, backup / "daemons")

    def _restore() -> None:
        try:
            if old_conf:
                _write_frr_conf(old_conf)
            else:
                FRR_CONF.unlink(missing_ok=True)
            write_file(FRR_DAEMONS, old_daemons, 0o644)
            if old_active:
                if old_enabled:
                    run(["systemctl", "enable", "frr"], timeout=30)
                _restart_frr()
                _wait_unit("frr", 20)
            elif old_enabled:
                run(["systemctl", "enable", "frr"], timeout=30)
                run(["systemctl", "stop", "frr"], timeout=60)
            else:
                run(["systemctl", "disable", "--now", "frr"], timeout=60)
        except Exception as exc:  # noqa: BLE001
            _log_net(f"ROUTING rollback failed: {exc}")

    try:
        write_file(FRR_DAEMONS, new_daemons, 0o644)
        _write_frr_conf(text)
        if not needed:
            proc = run(["systemctl", "disable", "--now", "frr"], timeout=60)
            if proc.returncode != 0:
                raise HelperError(
                    "FRR deaktivieren: "
                    + (proc.stderr.strip() or proc.stdout.strip())
                )
            if not _wait_unit_inactive("frr", 15):
                raise HelperError("FRR laeuft nach Deaktivierung weiter")
            return {
                "ok": True,
                "changed": True,
                "needed": False,
                "daemons": [],
                "service": service_state("frr"),
            }
        run(["systemctl", "enable", "frr"], timeout=30)
        restart = _restart_frr()
        if restart.returncode != 0:
            raise HelperError(
                "FRR restart: " + (restart.stderr.strip() or restart.stdout.strip())
            )
        if not _wait_unit("frr", 20):
            detail = run(
                ["systemctl", "status", "frr", "--no-pager", "-l"], timeout=15
            ).stdout
            raise HelperError("FRR startet nicht: " + detail[-1200:])
        verify = run(["vtysh", "-c", "show running-config"], timeout=20)
        if verify.returncode != 0:
            raise HelperError(
                "FRR laeuft nicht korrekt: "
                + (verify.stderr.strip() or verify.stdout.strip())[:800]
            )
        missing = [
            daemon
            for daemon in required_daemons
            if run(["pgrep", "-x", daemon], timeout=5).returncode != 0
        ]
        if missing:
            raise HelperError(
                "FRR-Daemon(s) nicht aktiv: " + ", ".join(missing)
            )
        return {
            "ok": True,
            "changed": True,
            "needed": True,
            "daemons": required_daemons,
            "service": service_state("frr"),
        }
    except Exception as exc:  # noqa: BLE001
        _restore()
        return {"ok": False, "error": str(exc)}


def routing_status() -> dict:
    state = None
    try:
        state, _ = _load_routing_state()
    except HelperError:
        state = None
    needed = routing.frr_needed(state) if isinstance(state, dict) else False
    required_daemons = (
        routing.frr_required_daemons(state) if isinstance(state, dict) else []
    )
    active = service_state("frr") == "active"
    commands = {
        "bgp_summary": ["vtysh", "-c", "show ip bgp summary"],
        "bgp_v6_summary": ["vtysh", "-c", "show ip bgp ipv6 unicast summary"],
        "ospf_neighbors": ["vtysh", "-c", "show ip ospf neighbor"],
        "ospf6_neighbors": ["vtysh", "-c", "show ipv6 ospf6 neighbor"],
        "routes_v4": ["ip", "-4", "route", "show"],
        "routes_v6": ["ip", "-6", "route", "show"],
    }
    outputs: dict[str, str] = {}
    inactive_msg = "FRR ist nicht aktiv (keine aktive Routing-Konfiguration)"
    for key, cmd in commands.items():
        if not active and key not in ("routes_v4", "routes_v6"):
            outputs[key] = inactive_msg
            continue
        try:
            proc = run(cmd, timeout=15)
            outputs[key] = (proc.stdout.strip() or proc.stderr.strip())[:6000]
        except Exception as exc:  # noqa: BLE001
            outputs[key] = f"Fehler: {exc}"
    return {
        "ok": True,
        "installed": bool(shutil.which("vtysh")),
        "needed": needed,
        "daemons": required_daemons,
        "service": service_state("frr"),
        "outputs": outputs,
    }


def _load_qos_state() -> tuple[dict, list[str]]:
    names = _known_network_interfaces()
    raw = read_json(QOS_FILE, qos.default_qos())
    try:
        return qos.normalize_qos(raw, names), names
    except qos.QosError as exc:
        raise HelperError(f"qos.json ungueltig: {exc}") from exc


def _validate_qos_script(text: str) -> None:
    test_path = Path(f"/run/scutarius-qos-test-{secrets.token_hex(4)}.sh")
    try:
        write_file(test_path, text, 0o700)
        proc = run(["bash", "-n", str(test_path)], timeout=20)
        if proc.returncode != 0:
            raise HelperError(
                "QoS-Skript Syntaxfehler: "
                + (proc.stderr.strip() or proc.stdout.strip())[:1000]
            )
    finally:
        test_path.unlink(missing_ok=True)


def qos_apply() -> dict:
    try:
        state, names = _load_qos_state()
        for item in state.get("interfaces") or []:
            if item.get("enabled", True) and not Path(
                f"/sys/class/net/{item['interface']}"
            ).exists():
                return {
                    "ok": False,
                    "error": f"QoS-Interface {item['interface']} ist derzeit nicht vorhanden",
                }
        text = qos.render_qos_script(state, names)
        _validate_qos_script(text)
    except (HelperError, qos.QosError) as exc:
        return {"ok": False, "error": str(exc)}

    old_script = QOS_SCRIPT.read_text(encoding="utf-8") if QOS_SCRIPT.exists() else None
    old_unit = QOS_UNIT.read_text(encoding="utf-8") if QOS_UNIT.exists() else None
    old_enabled = (
        run(["systemctl", "is-enabled", QOS_UNIT_NAME], timeout=15).stdout.strip()
        or "disabled"
    )

    def _restore() -> None:
        try:
            if old_script is None:
                QOS_SCRIPT.unlink(missing_ok=True)
            else:
                write_file(QOS_SCRIPT, old_script, 0o755)
            if old_unit is None:
                QOS_UNIT.unlink(missing_ok=True)
            else:
                write_file(QOS_UNIT, old_unit, 0o644)
            run(["systemctl", "daemon-reload"], timeout=30)
            if old_unit is not None:
                if old_enabled.startswith("enabled"):
                    run(["systemctl", "enable", QOS_UNIT_NAME], timeout=30)
                run(["systemctl", "restart", QOS_UNIT_NAME], timeout=120)
            else:
                run(["systemctl", "disable", "--now", QOS_UNIT_NAME], timeout=30)
        except Exception as exc:  # noqa: BLE001
            _log_net(f"QOS rollback failed: {exc}")

    try:
        write_file(QOS_SCRIPT, text, 0o755)
        write_file(QOS_UNIT, QOS_UNIT_TEXT, 0o644)
        run(["systemctl", "daemon-reload"], timeout=30)
        enable = run(["systemctl", "enable", QOS_UNIT_NAME], timeout=30)
        if enable.returncode != 0:
            raise HelperError(
                "scutarius-qos.service enable: "
                + (enable.stderr.strip() or enable.stdout.strip())
            )
        since = time.strftime("%Y-%m-%d %H:%M:%S")
        apply = run(["systemctl", "restart", QOS_UNIT_NAME], timeout=150)
        if apply.returncode != 0:
            journal = run(
                [
                    "journalctl",
                    "-u",
                    QOS_UNIT_NAME,
                    "--since",
                    since,
                    "--no-pager",
                    "-o",
                    "cat",
                ],
                timeout=15,
            ).stdout
            lines = [
                line.strip()
                for line in journal.splitlines()
                if line.strip()
                and not line.startswith(
                    ("Starting ", "Started ", "Stopping ", "Stopped ", "Deactivated ", "Finished ")
                )
            ]
            detail = " | ".join(lines[-8:])[-1200:]
            raise HelperError(
                "QoS-Anwendung: "
                + (detail or "scutarius-qos.service startete nicht (Journal leer)")
            )
        return {"ok": True}
    except Exception as exc:  # noqa: BLE001
        _restore()
        return {"ok": False, "error": str(exc)}


def qos_runtime() -> dict:
    return {
        "ok": True,
        "service": service_state(QOS_UNIT_NAME),
        "qdiscs": run(["tc", "qdisc", "show"], timeout=15).stdout[:6000],
        "classes": run(["tc", "class", "show"], timeout=15).stdout[:6000],
    }


# --------------------------------------------------------------------------
# Phase 7: diagnostics, scripts/cron, netwatch
# --------------------------------------------------------------------------
def _append_log_line(path: Path, text: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {text}\n")
        os.chmod(path, 0o640)
        try:
            shutil.chown(path, "root", "adm")
        except (OSError, LookupError):
            pass
    except OSError:
        pass


def _load_scripts_state() -> dict:
    raw = read_json(SCRIPTS_FILE, None)
    if raw is None:
        return autmod.default_scripts_state()
    try:
        return autmod.normalize_scripts_state(raw)
    except autmod.AutomationError as exc:
        raise HelperError(f"scripts.json ungueltig: {exc}") from exc


def _load_netwatch_state(script_ids: set[str] | None = None) -> dict:
    raw = read_json(NETWATCH_FILE, None)
    if raw is None:
        return autmod.default_netwatch_state()
    try:
        return autmod.normalize_netwatch_state(raw, script_ids)
    except autmod.AutomationError as exc:
        raise HelperError(f"netwatch.json ungueltig: {exc}") from exc


def _snapshot_paths(paths: list[Path]) -> dict[Path, tuple[bytes, int, int, int] | None]:
    snap: dict[Path, tuple[bytes, int, int, int] | None] = {}
    for path in paths:
        if path.exists():
            st = path.stat()
            snap[path] = (path.read_bytes(), st.st_mode & 0o777, st.st_uid, st.st_gid)
        else:
            snap[path] = None
    return snap


def _restore_paths(snap: dict[Path, tuple[bytes, int, int, int] | None]) -> None:
    for path, data in snap.items():
        if data is None:
            path.unlink(missing_ok=True)
            continue
        raw, mode, uid, gid = data
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".restore.tmp")
        tmp.write_bytes(raw)
        os.chmod(tmp, mode)
        try:
            shutil.chown(tmp, uid, gid)
        except (OSError, LookupError):
            pass
        os.replace(tmp, path)


def _validate_shell_syntax(text: str) -> None:
    test_path = Path(f"/run/scutarius-script-syntax-{secrets.token_hex(4)}.sh")
    try:
        write_file(test_path, text, 0o700)
        proc = run(["/bin/bash", "-n", str(test_path)], timeout=20)
        if proc.returncode != 0:
            detail = (proc.stderr.strip() or proc.stdout.strip())[-800:]
            raise HelperError("Skript-Syntaxfehler (bash -n): " + detail)
    finally:
        test_path.unlink(missing_ok=True)


def _script_runtime_data() -> dict:
    raw = read_json(SCRIPT_RUNTIME_FILE, None)
    if not isinstance(raw, dict):
        raw = {}
    if not isinstance(raw.get("scripts"), dict):
        raw["scripts"] = {}
    return raw


def _netwatch_runtime_data() -> dict:
    raw = read_json(NETWATCH_RUNTIME_FILE, None)
    if not isinstance(raw, dict):
        raw = {}
    if not isinstance(raw.get("monitors"), dict):
        raw["monitors"] = {}
    return raw


def _write_private_json(path: Path, data: dict) -> None:
    write_file(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n", 0o600)


def scripts_apply() -> dict:
    try:
        state = _load_scripts_state()
        script_ids = {item["id"] for item in state["scripts"]}
        raw_net = read_json(NETWATCH_FILE, None)
        if raw_net is not None:
            try:
                autmod.normalize_netwatch_state(raw_net, script_ids)
            except autmod.AutomationError as exc:
                raise HelperError(
                    "Skript wird noch von Netwatch referenziert oder State ungueltig: "
                    + str(exc)
                ) from exc
        rendered = {
            item["id"]: autmod.render_script_file(item) for item in state["scripts"]
        }
        for text in rendered.values():
            _validate_shell_syntax(text)
        cron_text = autmod.render_cron_file(state)
    except (autmod.AutomationError, HelperError) as exc:
        return {"ok": False, "error": str(exc)}

    existing = sorted(Path("/usr/local/sbin").glob("scutarius-script-*"))
    snap = _snapshot_paths(existing + [CRON_FILE])
    backup_dir = BACKUP_ROOT / f"scripts-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(4)}"
    try:
        backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        for path, data in snap.items():
            if data is not None:
                (backup_dir / path.name).write_bytes(data[0])
    except OSError as exc:
        return {"ok": False, "error": f"Skript-Backup fehlgeschlagen: {exc}"}

    def rollback() -> None:
        for path in Path("/usr/local/sbin").glob("scutarius-script-*"):
            if path not in snap:
                path.unlink(missing_ok=True)
        try:
            _restore_paths(snap)
        except OSError as exc:
            _log_net(f"SCRIPTS rollback failed: {exc}")

    try:
        desired: set[Path] = set()
        for script_id, text in rendered.items():
            path = Path(autmod.script_path(script_id))
            write_file(path, text, 0o700)
            try:
                shutil.chown(path, "root", "root")
            except (OSError, LookupError):
                pass
            desired.add(path)
        for path in existing:
            if path not in desired:
                path.unlink(missing_ok=True)
        write_file(CRON_FILE, cron_text, 0o644)
        if service_state("cron") != "active":
            proc = run(["systemctl", "enable", "--now", "cron"], timeout=30)
            if proc.returncode != 0:
                raise HelperError(
                    "cron-Dienst nicht startbar: "
                    + (proc.stderr.strip() or proc.stdout.strip())[:500]
                )
        return {
            "ok": True,
            "scripts": len(state["scripts"]),
            "jobs": len(state["jobs"]),
            "enabled_jobs": sum(
                1 for job in state["jobs"] if job.get("enabled", True)
            ),
        }
    except Exception as exc:  # noqa: BLE001
        rollback()
        return {"ok": False, "error": str(exc)}


def _decode_timeout_part(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def script_execute(script_id: str, source: str = "manual") -> dict:
    scripts_state = _load_scripts_state()
    script = next(
        (item for item in scripts_state["scripts"] if item["id"] == script_id), None
    )
    if script is None:
        return {"ok": False, "error": f"Skript {script_id} nicht gefunden"}
    path = Path(autmod.script_path(script_id))
    if not path.exists():
        return {
            "ok": False,
            "error": "Skriptdatei fehlt - Skripte anwenden/neu speichern",
        }
    lock_path = Path(f"/run/scutarius-script-{script_id}.lock")
    lock_fd = None
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"ok": False, "error": "Skript laeuft bereits"}
    except OSError as exc:
        if lock_fd is not None:
            os.close(lock_fd)
        return {"ok": False, "error": f"Skript-Lock fehlgeschlagen: {exc}"}
    try:
        env = {
            **os.environ,
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": "/root",
            "LANG": "C.UTF-8",
        }
        started = time.time()
        timed_out = False
        exit_code = 0
        output = ""
        try:
            proc = subprocess.run(
                ["/bin/bash", str(path)],
                capture_output=True,
                text=True,
                timeout=int(script["timeout_s"]),
                env=env,
                cwd="/",
            )
            exit_code = proc.returncode
            output = (proc.stdout or "") + (proc.stderr or "")
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            exit_code = 124
            output = (
                _decode_timeout_part(exc.stdout) + _decode_timeout_part(exc.stderr)
            )
            output += f"\n[Timeout nach {script['timeout_s']}s - Prozess beendet]"
        duration_ms = int((time.time() - started) * 1000)
        clipped = diagmod.clip_output(output, 16000)
        success = exit_code == 0 and not timed_out
        source_clean = str(source or "manual")[:64]
        _append_log_line(
            SCRIPTS_LOG_FILE,
            f"source={source_clean} script={script_id} name={script['name']!r} "
            f"exit={exit_code} timed_out={int(timed_out)} duration_ms={duration_ms}",
        )
        runtime = _script_runtime_data()
        runtime["scripts"][script_id] = {
            "time": int(time.time()),
            "source": source_clean,
            "success": success,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "duration_ms": duration_ms,
            "output_tail": clipped[-600:],
        }
        try:
            _write_private_json(SCRIPT_RUNTIME_FILE, runtime)
        except OSError as exc:
            _log_net(f"SCRIPT runtime write failed: {exc}")
        if not success:
            try:
                _send_webhook(
                    "scripts",
                    {
                        "script_id": script_id,
                        "name": script["name"],
                        "source": source_clean,
                        "exit_code": exit_code,
                        "timed_out": timed_out,
                        "duration_ms": duration_ms,
                    },
                )
            except Exception as exc:  # noqa: BLE001 - notifications must not break scripts
                _append_log_line(MONITORING_LOG_FILE, f"webhook hook error: {exc}")
        return {
            "ok": True,
            "success": success,
            "script_id": script_id,
            "name": script["name"],
            "source": source_clean,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "duration_ms": duration_ms,
            "output": clipped,
        }
    finally:
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)


def script_run(script_id: str, source: str = "manual") -> dict:
    sid = str(script_id or "").strip().lower()
    if not autmod.ID_RE.fullmatch(sid):
        return {"ok": False, "error": "Ungueltige Skript-ID"}
    src = "cron" if str(source or "").strip().lower() == "cron" else "manual"
    return script_execute(sid, src)


def scripts_runtime() -> dict:
    data = _script_runtime_data()
    log_lines: list[str] = []
    try:
        text = SCRIPTS_LOG_FILE.read_text(encoding="utf-8", errors="replace")
        log_lines = [line.rstrip("\n") for line in text.splitlines()[-60:]]
    except OSError:
        pass
    return {"ok": True, "runtime": data.get("scripts", {}), "log": log_lines}


def netwatch_apply() -> dict:
    try:
        scripts_state = _load_scripts_state()
        script_ids = {item["id"] for item in scripts_state["scripts"]}
        state = _load_netwatch_state(script_ids)
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    timer = Path(f"/etc/systemd/system/{NETWATCH_TIMER}")
    if not timer.exists():
        return {"ok": False, "error": f"{NETWATCH_TIMER} ist nicht installiert"}
    proc = run(["systemctl", "enable", "--now", NETWATCH_TIMER], timeout=30)
    if proc.returncode != 0:
        return {
            "ok": False,
            "error": "Netwatch-Timer nicht aktivierbar: "
            + (proc.stderr.strip() or proc.stdout.strip())[:500],
        }
    runtime = _netwatch_runtime_data()
    desired = {item["id"] for item in state["monitors"]}
    pruned = {
        key: value
        for key, value in (runtime.get("monitors") or {}).items()
        if key in desired
    }
    if pruned != runtime.get("monitors"):
        runtime["monitors"] = pruned
        try:
            _write_private_json(NETWATCH_RUNTIME_FILE, runtime)
        except OSError:
            pass
    return {"ok": True, "monitors": len(state["monitors"])}


def netwatch_status() -> dict:
    return {"ok": True, "runtime": _netwatch_runtime_data()}


def netwatch_run(force: bool = False) -> dict:
    try:
        scripts_state = _load_scripts_state()
        script_ids = {item["id"] for item in scripts_state["scripts"]}
        state = _load_netwatch_state(script_ids)
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    runtime = _netwatch_runtime_data()
    entries = runtime["monitors"]
    now = time.time()
    checked = 0
    up_count = 0
    down_count = 0
    for monitor in state["monitors"]:
        mid = monitor["id"]
        entry = entries.get(mid) if isinstance(entries.get(mid), dict) else {}
        if not monitor.get("enabled", True):
            continue
        try:
            last_check = float(entry.get("last_check") or 0)
        except (TypeError, ValueError):
            last_check = 0.0
        if not force and last_check and now - last_check < int(monitor["interval_s"]):
            continue
        checked += 1
        ok, latency, error = diagmod.probe_netwatch(
            monitor["host"],
            monitor["probe"],
            int(monitor["port"]),
            int(monitor["timeout_ms"]),
        )
        status = "up" if ok else "down"
        if ok:
            up_count += 1
        else:
            down_count += 1
        prev = str(entry.get("status") or "unknown")
        new_entry = {
            **entry,
            "status": status,
            "latency_ms": latency,
            "last_check": int(now),
            "last_error": error or "",
        }
        if prev != status:
            new_entry["last_change"] = int(now)
            if prev in ("up", "down"):
                direction = "up" if status == "up" else "down"
                script_id = (
                    monitor["up_script_id"]
                    if direction == "up"
                    else monitor["down_script_id"]
                )
                trigger = {
                    "time": int(now),
                    "direction": direction,
                    "from": prev,
                    "to": status,
                    "script_id": script_id,
                    "success": None,
                    "exit_code": None,
                    "error": "",
                }
                if script_id:
                    try:
                        res = script_execute(
                            script_id, f"netwatch:{mid}:{direction}"
                        )
                    except Exception as exc:  # noqa: BLE001 - monitor run must continue
                        res = {"ok": False, "error": str(exc)[:200]}
                    if res.get("ok"):
                        trigger["success"] = bool(res.get("success"))
                        trigger["exit_code"] = res.get("exit_code")
                    else:
                        trigger["success"] = False
                        trigger["error"] = str(res.get("error") or "")[:200]
                new_entry["last_trigger"] = trigger
                _append_log_line(
                    NETWATCH_LOG_FILE,
                    f"monitor={mid} name={monitor['name']!r} {prev}->{status} "
                    f"latency_ms={latency} script={script_id or '-'} "
                    f"script_ok={trigger['success']}",
                )
                try:
                    _send_webhook(
                        "netwatch",
                        {
                            "monitor_id": mid,
                            "name": monitor["name"],
                            "host": monitor["host"],
                            "probe": monitor["probe"],
                            "port": int(monitor["port"]),
                            "previous": prev,
                            "status": status,
                            "direction": "up" if status == "up" else "down",
                            "latency_ms": latency,
                            "error": str(error or "")[:200],
                            "script_id": script_id,
                            "script_success": trigger.get("success"),
                        },
                    )
                except Exception as exc:  # noqa: BLE001
                    _append_log_line(MONITORING_LOG_FILE, f"webhook hook error: {exc}")
            else:
                _append_log_line(
                    NETWATCH_LOG_FILE,
                    f"monitor={mid} name={monitor['name']!r} initial={status} "
                    f"latency_ms={latency} error={error[:120]}",
                )
        entries[mid] = new_entry
    desired = {item["id"] for item in state["monitors"]}
    runtime["monitors"] = {
        key: value for key, value in entries.items() if key in desired
    }
    runtime["last_run"] = int(now)
    try:
        _write_private_json(NETWATCH_RUNTIME_FILE, runtime)
    except OSError as exc:
        return {"ok": False, "error": f"Netwatch-Runtime nicht schreibbar: {exc}"}
    return {
        "ok": True,
        "checked": checked,
        "up": up_count,
        "down": down_count,
    }


def _parse_json_payload(payload: str) -> dict:
    try:
        data = json.loads(payload or "{}")
    except ValueError as exc:
        raise HelperError(f"JSON-Parameter ungueltig: {exc}") from exc
    if not isinstance(data, dict):
        raise HelperError("JSON-Parameter muss ein Objekt sein")
    return data


def _run_capture_argv(
    argv: list[str], timeout: float
) -> tuple[int, str, bool, int]:
    env = {
        **os.environ,
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C.UTF-8",
    }
    started = time.time()
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        return (
            proc.returncode,
            (proc.stdout or "") + (proc.stderr or ""),
            False,
            int((time.time() - started) * 1000),
        )
    except subprocess.TimeoutExpired as exc:
        output = _decode_timeout_part(exc.stdout) + _decode_timeout_part(exc.stderr)
        return 124, output, True, int((time.time() - started) * 1000)
    except FileNotFoundError as exc:
        raise HelperError(f"Befehl nicht gefunden: {argv[0]}") from exc
    except OSError as exc:
        raise HelperError(f"Befehl fehlgeschlagen: {exc}") from exc


def terminal_run(payload: str) -> dict:
    try:
        params = _parse_json_payload(payload)
        argv, display, timeout = diagmod.build_terminal(params)
    except (HelperError, diagmod.DiagnosticsError) as exc:
        return {"ok": False, "error": str(exc)}
    if not Path(argv[0]).exists():
        return {"ok": False, "error": f"{argv[0]} ist nicht installiert"}
    try:
        rc, output, timed_out, duration_ms = _run_capture_argv(argv, timeout + 3)
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "command": display,
        "output": diagmod.clip_output(output),
        "exit_code": rc,
        "timed_out": timed_out,
        "duration_ms": duration_ms,
    }


def scan_run(payload: str) -> dict:
    try:
        params = _parse_json_payload(payload)
        argv, display, timeout = diagmod.build_scan(params)
    except (HelperError, diagmod.DiagnosticsError) as exc:
        return {"ok": False, "error": str(exc)}
    if not Path(argv[0]).exists():
        return {"ok": False, "error": "nmap ist nicht installiert (Provisioning ausfuehren)"}
    profile = str(params.get("profile") or "discovery").strip().lower()
    try:
        rc, output, timed_out, duration_ms = _run_capture_argv(argv, timeout + 5)
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    hosts = None
    if profile == "discovery":
        hosts = diagmod.parse_nmap_xml_hosts(output)
        if hosts:
            def _lookup(host: dict) -> None:
                if ":" not in host.get("ip", ""):
                    host["netbios"] = diagmod.query_netbios_name(host["ip"], timeout=0.4)
            with ThreadPoolExecutor(max_workers=min(16, len(hosts))) as pool:
                list(pool.map(_lookup, hosts))
    return {
        "ok": True,
        "command": display,
        "output": diagmod.clip_output(output),
        "exit_code": rc,
        "timed_out": timed_out,
        "duration_ms": duration_ms,
        "hosts": hosts,
    }


def capture_run(payload: str) -> dict:
    try:
        params = _parse_json_payload(payload)
        interfaces = set(_known_network_interfaces()) | {"lo"}
        try:
            interfaces |= {entry.name for entry in Path("/sys/class/net").iterdir()}
        except OSError:
            pass
        argv, display, timeout = diagmod.build_capture(params, sorted(interfaces))
    except (HelperError, diagmod.DiagnosticsError) as exc:
        return {"ok": False, "error": str(exc)}
    if not Path(argv[0]).exists():
        return {"ok": False, "error": "tcpdump ist nicht installiert"}
    full = ["/usr/bin/timeout", "-s", "INT", str(int(timeout)), *argv]
    try:
        rc, output, timed_out, duration_ms = _run_capture_argv(
            full, float(timeout) + 5.0
        )
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "command": display,
        "output": diagmod.clip_output(output),
        "exit_code": rc,
        "timed_out": bool(timed_out or rc == 124),
        "duration_ms": duration_ms,
    }


def _enable_conntrack_acct() -> bool:
    path = Path("/proc/sys/net/netfilter/nf_conntrack_acct")
    try:
        if path.read_text(encoding="utf-8").strip() == "1":
            return True
        path.write_text("1\n", encoding="utf-8")
        return path.read_text(encoding="utf-8").strip() == "1"
    except OSError:
        return False


def _parse_port_filter(value: str) -> list[tuple[int, int]] | None:
    text = str(value or "").strip()
    if not text:
        return None
    ranges: list[tuple[int, int]] = []
    for part in re.split(r"[\s,;]+", text):
        if not part:
            continue
        if "-" in part:
            left, _, right = part.partition("-")
            if not left.isdigit() or not right.isdigit():
                raise HelperError(f"Ungueltiger Port-Filter: {part!r}")
            start, end = int(left), int(right)
        else:
            if not part.isdigit():
                raise HelperError(f"Ungueltiger Port-Filter: {part!r}")
            start = end = int(part)
        if not (1 <= start <= 65535 and 1 <= end <= 65535) or start > end:
            raise HelperError(f"Ungueltiger Port-Filter: {part!r}")
        ranges.append((start, end))
    return ranges


def _flow_port_matches(port_text: object, ranges: list[tuple[int, int]]) -> bool:
    try:
        port = int(str(port_text).strip())
    except (TypeError, ValueError):
        return False
    return any(start <= port <= end for start, end in ranges)


def torch_data(
    iface: str = "",
    ip_filter: str = "",
    port_filter: str = "",
    proto_filter: str = "",
    limit: int = 100,
) -> dict:
    interfaces: dict[str, dict] = {}

    def _stat(path: Path) -> int:
        try:
            return int(path.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            return 0

    try:
        for entry in sorted(Path("/sys/class/net").iterdir(), key=lambda p: p.name):
            name = entry.name
            if name == "lo":
                continue
            stats = entry / "statistics"
            interfaces[name] = {
                "rx_bytes": _stat(stats / "rx_bytes"),
                "tx_bytes": _stat(stats / "tx_bytes"),
                "rx_packets": _stat(stats / "rx_packets"),
                "tx_packets": _stat(stats / "tx_packets"),
                "rx_errors": _stat(stats / "rx_errors"),
                "tx_errors": _stat(stats / "tx_errors"),
                "rx_dropped": _stat(stats / "rx_dropped"),
                "tx_dropped": _stat(stats / "tx_dropped"),
                "operstate": ifaces.link_state(
                    name,
                    (entry / "operstate").read_text(encoding="utf-8").strip()
                    if (entry / "operstate").exists()
                    else "unknown",
                ),
            }
    except OSError:
        pass

    iface_q = str(iface or "").strip().lower()
    ip_q = str(ip_filter or "").strip()
    port_q = str(port_filter or "").strip()
    proto_q = str(proto_filter or "").strip().lower()
    try:
        limit_n = max(10, min(int(limit or 100), 500))
    except (TypeError, ValueError):
        limit_n = 100
    ip_network = None
    ip_address = None
    if ip_q:
        try:
            if "/" in ip_q:
                ip_network = ipaddress.ip_network(ip_q, strict=False)
            else:
                ip_address = ipaddress.ip_address(ip_q)
        except ValueError as exc:
            raise HelperError(f"Ungueltiger IP-Filter: {ip_q!r}") from exc
    port_ranges = _parse_port_filter(port_q)
    if proto_q and proto_q not in (
        "tcp", "udp", "icmp", "icmpv6", "sctp", "dccp", "gre", "esp", "ah",
    ):
        raise HelperError(f"Ungueltiges Protokoll im Filter: {proto_q!r}")
    if iface_q and not re.fullmatch(r"[a-z0-9][a-z0-9_.*-]{0,14}", iface_q):
        raise HelperError(f"Ungueltiges Interface im Filter: {iface_q!r}")

    flows: list[dict] = []
    flows_source = ""
    errors: list[str] = []
    accounting = _enable_conntrack_acct()
    conntrack_bin = shutil.which("conntrack") or (
        "/usr/sbin/conntrack" if Path("/usr/sbin/conntrack").exists() else ""
    )

    def try_conntrack(extra_args: list[str], source: str) -> bool:
        nonlocal flows, flows_source
        if not conntrack_bin:
            return False
        try:
            proc = run([conntrack_bin, *extra_args], timeout=20)
        except Exception as exc:  # noqa: BLE001
            errors.append(str(exc)[:300])
            return False
        if proc.returncode == 0:
            parsed = diagmod.parse_conntrack(proc.stdout, 2000)
            if parsed or "0 flow entries" in proc.stdout:
                flows = parsed
                flows_source = source
                errors.clear()
                return True
            return False
        errors.append((proc.stderr or proc.stdout).strip()[:300] or "conntrack exit != 0")
        return False

    tried = try_conntrack(["-L", "-o", "extended"], "conntrack")
    if not tried and not flows and conntrack_bin:
        tried = try_conntrack(["-L"], "conntrack-plain")
    if not flows and (errors or not tried):
        for proc_path in (Path("/proc/net/nf_conntrack"), Path("/proc/net/ip_conntrack")):
            try:
                raw = proc_path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                if proc_path.name == "nf_conntrack":
                    errors.append(f"{proc_path}: {exc}")
                continue
            flows = diagmod.parse_conntrack(raw, 2000)
            flows_source = str(proc_path)
            errors.clear()
            break
    if not flows and errors:
        # Last attempt: some installations had nf_conntrack not loaded yet.
        modprobe = shutil.which("modprobe") or "/sbin/modprobe"
        try:
            run([modprobe, "nf_conntrack"], timeout=10)
            accounting = _enable_conntrack_acct() or accounting
        except Exception:  # noqa: BLE001
            pass
        if try_conntrack(["-L", "-o", "extended"], "conntrack"):
            errors.clear()
    flows_error = "; ".join(errors)[:300] if errors and not flows else ""

    resolved = diagmod.resolve_flow_interfaces(flows, _eve_interfaces())
    filtered: list[dict] = []
    for flow in resolved:
        if iface_q:
            names = {
                str(flow.get("iface_src") or "").lower(),
                str(flow.get("iface_dst") or "").lower(),
            }
            if iface_q not in names:
                continue
        if ip_network is not None or ip_address is not None:
            matched_ip = False
            for field in ("src", "dst"):
                try:
                    addr = ipaddress.ip_address(str(flow.get(field) or ""))
                except ValueError:
                    continue
                if ip_network is not None and addr in ip_network:
                    matched_ip = True
                elif ip_address is not None and addr == ip_address:
                    matched_ip = True
                if matched_ip:
                    break
            if not matched_ip:
                continue
        if port_ranges is not None:
            if not (
                _flow_port_matches(flow.get("sport"), port_ranges)
                or _flow_port_matches(flow.get("dport"), port_ranges)
            ):
                continue
        if proto_q and str(flow.get("proto") or "").lower() != proto_q:
            continue
        filtered.append(flow)
    return {
        "ok": True,
        "time": time.time(),
        "interfaces": interfaces,
        "flows": filtered[:limit_n],
        "flows_total": len(resolved),
        "flows_filtered": len(filtered),
        "flows_error": flows_error,
        "flows_source": flows_source,
        "filters": {
            "iface": iface_q,
            "ip": ip_q,
            "port": port_q,
            "proto": proto_q,
            "limit": limit_n,
        },
        "accounting": accounting,
    }


# --------------------------------------------------------------------------
# Phase 8: DNS-Filter (dnsmasq drop-in, sources fetch)
# --------------------------------------------------------------------------
def _load_dns_filter_state() -> dict:
    raw = read_json(DNS_FILTER_FILE, None)
    if raw is None:
        return dnsfmod.default_state()
    try:
        return dnsfmod.normalize_state(raw)
    except dnsfmod.DnsFilterError as exc:
        raise HelperError(f"dns-filter.json ungueltig: {exc}") from exc


def _dns_filter_job_locked() -> bool:
    try:
        fd = os.open(str(DNS_FILTER_JOB_LOCK), os.O_CREAT | os.O_RDWR, 0o600)
    except OSError:
        return False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return True
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        return False
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _dns_filter_job_write(job: dict) -> None:
    now = int(time.time())
    job["version"] = 1
    job["updated_at"] = now
    path = DNS_FILTER_JOB_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".dnsfilter-job-", suffix=".json"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(job, handle, ensure_ascii=False)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _dns_filter_job_new(sources: list[dict]) -> dict:
    now = int(time.time())
    return {
        "version": 1,
        "id": secrets.token_hex(4),
        "state": "starting",
        "phase": "start",
        "started_at": now,
        "updated_at": now,
        "finished_at": 0,
        "message": "Update wird gestartet...",
        "sources_total": len(sources),
        "sources_done": 0,
        "sources_ok": 0,
        "sources_failed": 0,
        "domains_loaded": 0,
        "current_source_id": "",
        "current_source_name": "",
        "current_url": "",
        "current_bytes": 0,
        "current_total_bytes": 0,
        "current_lines": 0,
        "current_domains": 0,
        "retry_at": 0,
        "retry_attempt": 0,
        "results": [],
    }


def _dns_filter_job_read(fix_stale: bool = True) -> dict | None:
    try:
        raw = read_json(DNS_FILTER_JOB_FILE, None)
    except HelperError:
        return None
    if not isinstance(raw, dict):
        return None
    job = dict(raw)
    now = int(time.time())
    job["version"] = 1
    job["id"] = str(job.get("id") or "")
    job["state"] = str(job.get("state") or "error")
    job["phase"] = str(job.get("phase") or "done")
    job["message"] = str(job.get("message") or "")[:400]
    for key in (
        "started_at",
        "updated_at",
        "finished_at",
        "sources_total",
        "sources_done",
        "sources_ok",
        "sources_failed",
        "domains_loaded",
        "current_bytes",
        "current_total_bytes",
        "current_lines",
        "current_domains",
        "retry_at",
        "retry_attempt",
    ):
        try:
            job[key] = int(job.get(key) or 0)
        except (TypeError, ValueError):
            job[key] = 0
    for key in (
        "current_source_id",
        "current_source_name",
        "current_url",
    ):
        job[key] = str(job.get(key) or "")[:300]
    if not isinstance(job.get("results"), list):
        job["results"] = []
    job["retry_in"] = max(0, job["retry_at"] - now) if job["retry_at"] else 0
    if fix_stale and job["state"] in ("starting", "running"):
        last_activity = max(job["started_at"], job["updated_at"])
        if now - last_activity > 15 and not _dns_filter_job_locked():
            job.update(
                state="error",
                phase="done",
                finished_at=now,
                message="Update abgebrochen (Hintergrundprozess nicht mehr aktiv)",
                retry_at=0,
                retry_in=0,
            )
            try:
                _dns_filter_job_write(job)
            except OSError:
                pass
    return job


def dns_filter_update_status() -> dict:
    return {"ok": True, "job": _dns_filter_job_read()}


def dns_filter_update_start() -> dict:
    try:
        state = _load_dns_filter_state()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    targets = [source for source in state.get("sources") or [] if source.get("enabled", True)]
    if not targets:
        return {"ok": False, "error": "Keine aktiven Quellen zum Aktualisieren"}
    current = _dns_filter_job_read()
    if current and current.get("state") in ("starting", "running"):
        return {"ok": True, "started": False, "job": current}
    job = _dns_filter_job_new(targets)
    _dns_filter_job_write(job)
    try:
        with open(DNS_FILTER_JOB_LOG, "ab") as log_handle:
            try:
                os.chmod(DNS_FILTER_JOB_LOG, 0o600)
            except OSError:
                pass
            subprocess.Popen(
                [
                    sys.executable,
                    os.path.abspath(__file__),
                    "dns-filter-update-run",
                    job["id"],
                ],
                stdin=subprocess.DEVNULL,
                stdout=log_handle,
                stderr=log_handle,
                start_new_session=True,
                close_fds=True,
                cwd="/",
            )
    except OSError as exc:
        job.update(
            state="error",
            phase="done",
            finished_at=int(time.time()),
            message=f"Start fehlgeschlagen: {exc}"[:300],
        )
        try:
            _dns_filter_job_write(job)
        except OSError:
            pass
        return {"ok": False, "error": f"Update konnte nicht gestartet werden: {exc}"}
    return {"ok": True, "started": True, "job": job}


def dns_filter_status() -> dict:
    try:
        state = _load_dns_filter_state()
        summary = dnsfmod.summary(state)
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "summary": summary,
        "dnsmasq": service_state("dnsmasq"),
        "config_file": str(DNS_FILTER_CONF),
        "config_exists": DNS_FILTER_CONF.exists(),
        "update_job": _dns_filter_job_read(),
    }


def _dnsmasq_test_file(path: Path, timeout: int = 600) -> None:
    proc = run(["dnsmasq", "--test", "-C", str(path)], timeout=timeout)
    if proc.returncode != 0:
        raise HelperError(
            "dnsmasq --test: " + (proc.stderr.strip() or proc.stdout.strip())[-1200:]
        )


def _files_equal_bytes(a: Path, b: Path) -> bool:
    try:
        if a.stat().st_size != b.stat().st_size:
            return False
        with open(a, "rb") as fa, open(b, "rb") as fb:
            while True:
                ca = fa.read(1024 * 1024)
                cb = fb.read(1024 * 1024)
                if ca != cb:
                    return False
                if not ca:
                    return True
    except OSError:
        return False


def _prune_dns_filter_source_files(state: dict) -> None:
    referenced = {
        str(source.get("domains_file") or "")
        for source in state.get("sources") or []
        if source.get("domains_file")
    }
    if not DNS_FILTER_SOURCE_DIR.is_dir():
        return
    for entry in DNS_FILTER_SOURCE_DIR.iterdir():
        if not entry.is_file() or entry.name.startswith("."):
            continue
        if entry.name not in referenced:
            entry.unlink(missing_ok=True)


def dns_filter_apply() -> dict:
    try:
        state = _load_dns_filter_state()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    file_backed = any(
        source.get("domains_file")
        for source in state.get("sources") or []
        if source.get("enabled", True)
    )
    summary = dnsfmod.summary(state)
    if file_backed:
        render_file = Path("/run/scutarius-dnsfilter-render.conf")
        try:
            with open(render_file, "w", encoding="utf-8", buffering=1024 * 1024) as handle:
                for line in dnsfmod.iter_filter_lines(state, DNS_FILTER_SOURCE_DIR):
                    handle.write(line)
                    handle.write("\n")
            os.chmod(render_file, 0o600)
            _dnsmasq_test_file(render_file, timeout=600)
        except (OSError, dnsfmod.DnsFilterError, HelperError) as exc:
            render_file.unlink(missing_ok=True)
            return {"ok": False, "error": str(exc)}
        if DNS_FILTER_CONF.exists() and _files_equal_bytes(DNS_FILTER_CONF, render_file):
            render_file.unlink(missing_ok=True)
            _prune_dns_filter_source_files(state)
            return {
                "ok": True,
                "changed": False,
                "dnsmasq_restarted": False,
                "enabled": state["enabled"],
                "mode": state["mode"],
                **summary,
            }
        backup_dir = BACKUP_ROOT / (
            f"{dnsfmod.BACKUP_PREFIX}{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(4)}"
        )
        backup_conf = backup_dir / "scutarius-filter.conf"
        had_current = DNS_FILTER_CONF.exists()
        try:
            backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            if had_current:
                shutil.copyfile(DNS_FILTER_CONF, backup_conf)
        except OSError as exc:
            render_file.unlink(missing_ok=True)
            return {"ok": False, "error": f"DNS-Filter-Backup fehlgeschlagen: {exc}"}

        def _dnsmasq_wanted() -> bool:
            if service_state("dnsmasq") == "active":
                return True
            proc = run(["systemctl", "is-enabled", "dnsmasq"], timeout=10)
            return proc.returncode == 0 and proc.stdout.strip() in (
                "enabled",
                "enabled-runtime",
            )

        wanted_before = _dnsmasq_wanted()

        def rollback_large() -> None:
            try:
                if had_current and backup_conf.exists():
                    tmp_back = DNS_FILTER_CONF.with_name(".scutarius-filter-rollback.conf")
                    shutil.copyfile(backup_conf, tmp_back)
                    os.chmod(tmp_back, 0o644)
                    os.replace(tmp_back, DNS_FILTER_CONF)
                elif not had_current:
                    DNS_FILTER_CONF.unlink(missing_ok=True)
            except OSError as exc:
                _log_net(f"DNS-FILTER rollback restore failed: {exc}")
            if wanted_before:
                try:
                    run(["systemctl", "reset-failed", "dnsmasq"], timeout=15)
                    run(["systemctl", "restart", "dnsmasq"], timeout=600)
                    _wait_unit("dnsmasq", 120)
                except Exception as exc:  # noqa: BLE001
                    _log_net(f"DNS-FILTER rollback restart failed: {exc}")

        try:
            tmp_target = DNS_FILTER_CONF.with_name(".scutarius-filter.conf.tmp")
            shutil.copyfile(render_file, tmp_target)
            os.chmod(tmp_target, 0o644)
            try:
                shutil.chown(tmp_target, "root", "root")
            except (OSError, LookupError):
                pass
            os.replace(tmp_target, DNS_FILTER_CONF)
            restarted = False
            if wanted_before:
                run(["systemctl", "reset-failed", "dnsmasq"], timeout=15)
                proc = run(["systemctl", "restart", "dnsmasq"], timeout=600)
                if proc.returncode != 0:
                    raise HelperError(
                        "dnsmasq-Restart fehlgeschlagen: "
                        + (proc.stderr.strip() or proc.stdout.strip())[:400]
                    )
                if not _wait_unit("dnsmasq", 180):
                    raise HelperError("dnsmasq ist nach Neustart nicht aktiv")
                restarted = True
            render_file.unlink(missing_ok=True)
            _prune_dns_filter_source_files(state)
            return {
                "ok": True,
                "changed": True,
                "dnsmasq_restarted": restarted,
                "enabled": state["enabled"],
                "mode": state["mode"],
                **summary,
            }
        except Exception as exc:  # noqa: BLE001
            rollback_large()
            render_file.unlink(missing_ok=True)
            return {"ok": False, "error": f"DNS-Filter konnte nicht angewendet werden: {exc}"}

    try:
        rendered = dnsfmod.render_filter_conf(state)
        _dnsmasq_test(rendered)
    except (HelperError, dnsfmod.DnsFilterError) as exc:
        return {"ok": False, "error": str(exc)}
    current: str | None = None
    if DNS_FILTER_CONF.exists():
        try:
            current = DNS_FILTER_CONF.read_text(encoding="utf-8")
        except OSError as exc:
            return {"ok": False, "error": f"{DNS_FILTER_CONF} nicht lesbar: {exc}"}
    if current == rendered:
        _prune_dns_filter_source_files(state)
        return {
            "ok": True,
            "changed": False,
            "dnsmasq_restarted": False,
            "enabled": state["enabled"],
            "mode": state["mode"],
            **summary,
        }
    snap = _snapshot_paths([DNS_FILTER_CONF])
    backup_dir = BACKUP_ROOT / (
        f"{dnsfmod.BACKUP_PREFIX}{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(4)}"
    )
    try:
        backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if current is not None:
            (backup_dir / "scutarius-filter.conf").write_text(current, encoding="utf-8")
    except OSError as exc:
        return {"ok": False, "error": f"DNS-Filter-Backup fehlgeschlagen: {exc}"}
    def _dnsmasq_wanted() -> bool:
        if service_state("dnsmasq") == "active":
            return True
        proc = run(["systemctl", "is-enabled", "dnsmasq"], timeout=10)
        return proc.returncode == 0 and proc.stdout.strip() in (
            "enabled",
            "enabled-runtime",
        )

    wanted_before = _dnsmasq_wanted()

    def rollback() -> None:
        try:
            _restore_paths(snap)
        except OSError as exc:
            _log_net(f"DNS-FILTER rollback restore failed: {exc}")
        if wanted_before:
            try:
                run(["systemctl", "reset-failed", "dnsmasq"], timeout=15)
                run(["systemctl", "restart", "dnsmasq"], timeout=60)
                _wait_unit("dnsmasq", 20)
            except Exception as exc:  # noqa: BLE001
                _log_net(f"DNS-FILTER rollback restart failed: {exc}")

    try:
        write_file(DNS_FILTER_CONF, rendered, 0o644)
        try:
            shutil.chown(DNS_FILTER_CONF, "root", "root")
        except (OSError, LookupError):
            pass
        restarted = False
        if wanted_before:
            run(["systemctl", "reset-failed", "dnsmasq"], timeout=15)
            proc = run(["systemctl", "restart", "dnsmasq"], timeout=60)
            if proc.returncode != 0:
                raise HelperError(
                    "dnsmasq-Restart fehlgeschlagen: "
                    + (proc.stderr.strip() or proc.stdout.strip())[:400]
                )
            if not _wait_unit("dnsmasq", 20):
                raise HelperError("dnsmasq ist nach Neustart nicht aktiv")
            restarted = True
        _prune_dns_filter_source_files(state)
        return {
            "ok": True,
            "changed": True,
            "dnsmasq_restarted": restarted,
            "enabled": state["enabled"],
            "mode": state["mode"],
            **summary,
        }
    except Exception as exc:  # noqa: BLE001
        rollback()
        return {"ok": False, "error": f"DNS-Filter konnte nicht angewendet werden: {exc}"}


class _LimitedRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urljoin(req.full_url, newurl)
        if urllib.parse.urlsplit(target).scheme.lower() not in ("http", "https"):
            raise urllib.error.HTTPError(
                target, code, "Redirect auf unerlaubtes Schema", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, target)


def _dns_filter_source_dir() -> Path:
    DNS_FILTER_SOURCE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(DNS_FILTER_SOURCE_DIR, 0o700)
        shutil.chown(DNS_FILTER_SOURCE_DIR, "root", "root")
    except (OSError, LookupError):
        pass
    return DNS_FILTER_SOURCE_DIR


def _dns_filter_retry_delay(exc: urllib.error.HTTPError, attempt: int) -> int:
    raw = ""
    try:
        if exc.headers is not None:
            raw = str(exc.headers.get("Retry-After") or "").strip()
    except Exception:  # noqa: BLE001
        raw = ""
    if raw.isdigit():
        value = int(raw)
        if value > 0:
            return min(max(value, 5), 900)
    return min(60 * (2 ** (attempt - 1)), 300)


def _dns_filter_fetch_one(opener, sid: str, url: str, progress=None) -> dict:
    source_dir = _dns_filter_source_dir()
    token = secrets.token_hex(4)
    temp_path = source_dir / f".fetch-{sid[:16]}-{token}.tmp"
    final_name = f"{sid[:16]}-{token}.txt"
    final_path = source_dir / final_name
    seen: set[str] = set()
    large_mode = False
    handle = None
    written_count = 0
    skipped = 0
    lines = 0
    max_attempts = 3

    def report(payload: dict) -> None:
        if not progress:
            return
        try:
            progress(payload)
        except Exception:  # noqa: BLE001 - progress must never break the fetch
            pass

    try:
        for attempt in range(1, max_attempts + 1):
            if handle is not None:
                try:
                    handle.close()
                except Exception:  # noqa: BLE001
                    pass
                handle = None
            temp_path.unlink(missing_ok=True)
            seen = set()
            large_mode = False
            written_count = 0
            skipped = 0
            lines = 0
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "scutarius-dnsfilter/1.0",
                    "Accept": "text/plain,*/*",
                },
            )
            try:
                with opener.open(req, timeout=180) as resp:
                    status = getattr(resp, "status", 200)
                    if status != 200:
                        raise HelperError(f"HTTP {status}")
                    total_bytes = 0
                    try:
                        total_bytes = int(resp.headers.get("Content-Length") or 0)
                    except (TypeError, ValueError, AttributeError):
                        total_bytes = 0
                    bytes_read = 0
                    last_report = time.time()
                    report(
                        {
                            "phase": "fetch",
                            "attempt": attempt,
                            "bytes": 0,
                            "total_bytes": total_bytes,
                            "lines": 0,
                            "domains": 0,
                        }
                    )
                    for raw_line in resp:
                        if isinstance(raw_line, (bytes, bytearray)):
                            bytes_read += len(raw_line)
                            line_text = raw_line.decode("utf-8", "replace")
                        else:
                            text_line = str(raw_line)
                            bytes_read += len(text_line.encode("utf-8"))
                            line_text = text_line
                        lines += 1
                        try:
                            found, line_skipped = dnsfmod.parse_blocklist_line(line_text)
                        except Exception:  # noqa: BLE001
                            continue
                        skipped += line_skipped
                        for domain in found:
                            if not large_mode:
                                if domain in seen:
                                    continue
                                seen.add(domain)
                                if len(seen) > dnsfmod.INLINE_DOMAIN_LIMIT:
                                    large_mode = True
                                    handle = open(
                                        temp_path,
                                        "w",
                                        encoding="utf-8",
                                        buffering=1024 * 1024,
                                    )
                                    for item in sorted(seen):
                                        handle.write(item)
                                        handle.write("\n")
                                    written_count = len(seen)
                                    seen.clear()
                                continue
                            handle.write(domain)
                            handle.write("\n")
                            written_count += 1
                        nowf = time.time()
                        if nowf - last_report >= 0.5:
                            count = written_count if large_mode else len(seen)
                            report(
                                {
                                    "phase": "fetch",
                                    "attempt": attempt,
                                    "bytes": bytes_read,
                                    "total_bytes": total_bytes,
                                    "lines": lines,
                                    "domains": count,
                                }
                            )
                            last_report = nowf
                    if handle is not None:
                        handle.close()
                        handle = None
                    count = written_count if large_mode else len(seen)
                    report(
                        {
                            "phase": "fetch",
                            "attempt": attempt,
                            "bytes": bytes_read,
                            "total_bytes": total_bytes,
                            "lines": lines,
                            "domains": count,
                        }
                    )
                    if large_mode:
                        if written_count <= 0:
                            return {"ok": False, "error": "Keine gueltigen Domains in der Liste gefunden"}
                        os.chmod(temp_path, 0o600)
                        os.replace(temp_path, final_path)
                        try:
                            shutil.chown(final_path, "root", "root")
                        except (OSError, LookupError):
                            pass
                        return {
                            "ok": True,
                            "domains_file": final_name,
                            "domain_count": written_count,
                            "count": written_count,
                            "skipped": skipped,
                            "truncated": False,
                            "lines": lines,
                        }
                    if not seen:
                        return {"ok": False, "error": "Keine gueltigen Domains in der Liste gefunden"}
                    domains = sorted(seen)
                    return {
                        "ok": True,
                        "domains": domains,
                        "count": len(domains),
                        "skipped": skipped,
                        "truncated": False,
                        "lines": lines,
                    }
            except urllib.error.HTTPError as exc:
                if exc.code in (429, 502, 503, 504) and attempt < max_attempts:
                    delay = _dns_filter_retry_delay(exc, attempt)
                    report(
                        {
                            "phase": "wait",
                            "attempt": attempt,
                            "retry_attempt": attempt,
                            "retry_at": int(time.time() + delay),
                            "wait_seconds": delay,
                            "error": f"HTTP {exc.code}: {exc.reason}"[:120],
                        }
                    )
                    time.sleep(delay)
                    continue
                return {
                    "ok": False,
                    "error": f"HTTP {exc.code}: {exc.reason}"[:200],
                }
            except urllib.error.URLError as exc:
                return {"ok": False, "error": f"Abruf fehlgeschlagen: {exc.reason}"[:200]}
            except HelperError as exc:
                return {"ok": False, "error": str(exc)[:200]}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": str(exc)[:200]}
        return {"ok": False, "error": "Abruf fehlgeschlagen"}
    finally:
        if handle is not None:
            try:
                handle.close()
            except Exception:  # noqa: BLE001
                pass
        temp_path.unlink(missing_ok=True)


def dns_filter_fetch(payload: str) -> dict:
    try:
        params = _parse_json_payload(payload)
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    sources = params.get("sources")
    if not isinstance(sources, list) or not sources:
        return {"ok": False, "error": "Keine Quellen zum Laden"}
    if len(sources) > dnsfmod.MAX_SOURCES:
        return {"ok": False, "error": "Zu viele Quellen"}
    opener = urllib.request.build_opener(_LimitedRedirectHandler())
    results: dict[str, dict] = {}
    for item in sources:
        if not isinstance(item, dict):
            continue
        sid = str(item.get("id") or "")
        try:
            url = dnsfmod.normalize_source_url(item.get("url"))
        except dnsfmod.DnsFilterError as exc:
            results[sid] = {"ok": False, "error": str(exc)[:200]}
            continue
        results[sid] = _dns_filter_fetch_one(opener, sid, url)
    return {"ok": True, "results": results}


def dns_filter_update_run(job_id: str = "") -> dict:
    """Background worker: fetch enabled sources, merge into state and apply."""
    DNS_FILTER_JOB_LOCK.parent.mkdir(parents=True, exist_ok=True)
    try:
        lock_fd = os.open(str(DNS_FILTER_JOB_LOCK), os.O_CREAT | os.O_RDWR, 0o600)
    except OSError as exc:
        return {"ok": False, "error": f"Lock nicht moeglich: {exc}"}
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return {"ok": False, "error": "Update laeuft bereits"}
        job = _dns_filter_job_read(fix_stale=False)
        if job is None or (job_id and job.get("id") != job_id):
            job = _dns_filter_job_new([])
            if job_id:
                job["id"] = job_id
        job.update(
            state="running",
            phase="fetch",
            finished_at=0,
            message="Quellen werden geladen...",
            retry_at=0,
            retry_attempt=0,
            results=[],
        )
        last_write = [0.0]

        def touch(force: bool = False) -> None:
            nowf = time.time()
            if force or nowf - last_write[0] >= 0.5:
                try:
                    _dns_filter_job_write(job)
                except OSError:
                    pass
                last_write[0] = nowf

        try:
            state = _load_dns_filter_state()
            targets = [
                source
                for source in state.get("sources") or []
                if source.get("enabled", True)
            ]
            if not targets:
                raise HelperError("Keine aktiven Quellen zum Aktualisieren")
            job["sources_total"] = len(targets)
            job["sources_done"] = 0
            job["sources_ok"] = 0
            job["sources_failed"] = 0
            job["domains_loaded"] = 0
            touch(True)
            opener = urllib.request.build_opener(_LimitedRedirectHandler())
            results: dict[str, dict] = {}
            for index, source in enumerate(targets):
                sid = str(source.get("id") or "")
                job.update(
                    phase="fetch",
                    current_source_id=sid,
                    current_source_name=str(source.get("name") or "")[:200],
                    current_url=str(source.get("url") or "")[:300],
                    current_bytes=0,
                    current_total_bytes=0,
                    current_lines=0,
                    current_domains=0,
                    retry_at=0,
                    retry_attempt=0,
                    message=f"Lade Quelle {index + 1}/{len(targets)}: {source.get('name') or sid}",
                )
                touch(True)

                def progress(info: dict) -> None:
                    if info.get("phase") == "wait":
                        job.update(
                            phase="wait",
                            retry_at=int(info.get("retry_at") or 0),
                            retry_attempt=int(info.get("retry_attempt") or 0),
                            message=(
                                f"{info.get('error') or 'HTTP-Fehler'} - "
                                f"neuer Versuch in {int(info.get('wait_seconds') or 0)} s"
                            ),
                        )
                    else:
                        job.update(
                            phase="fetch",
                            retry_at=0,
                            retry_attempt=0,
                            current_bytes=int(info.get("bytes") or 0),
                            current_total_bytes=int(info.get("total_bytes") or 0),
                            current_lines=int(info.get("lines") or 0),
                            current_domains=int(info.get("domains") or 0),
                        )
                    touch()

                try:
                    url = dnsfmod.normalize_source_url(source.get("url"))
                except dnsfmod.DnsFilterError as exc:
                    result = {"ok": False, "error": str(exc)[:200]}
                else:
                    result = _dns_filter_fetch_one(opener, sid, url, progress=progress)
                results[sid] = result
                job["sources_done"] = index + 1
                if result.get("ok"):
                    job["sources_ok"] += 1
                    job["domains_loaded"] += int(
                        result.get("domain_count") or result.get("count") or 0
                    )
                else:
                    job["sources_failed"] += 1
                job["results"].append(
                    {
                        "id": sid,
                        "name": str(source.get("name") or "")[:200],
                        "ok": bool(result.get("ok")),
                        "error": str(result.get("error") or "")[:200],
                        "domain_count": int(
                            result.get("domain_count") or result.get("count") or 0
                        ),
                    }
                )
                job.update(phase="fetch", retry_at=0, retry_attempt=0)
                touch(True)

            job.update(
                phase="apply",
                message="Filter wird angewendet...",
                current_bytes=0,
                current_total_bytes=0,
                retry_at=0,
                retry_in=0,
            )
            touch(True)
            current = _load_dns_filter_state()
            try:
                old_text: str | None = DNS_FILTER_FILE.read_text(encoding="utf-8")
            except OSError:
                old_text = None
            candidate = copy.deepcopy(current)
            now = int(time.time())
            for source in candidate["sources"]:
                if not source.get("enabled", True):
                    continue
                result = results.get(source["id"])
                if result is None:
                    continue
                if result.get("ok"):
                    domains = result.get("domains")
                    if not isinstance(domains, list):
                        domains = []
                    domains_file = str(result.get("domains_file") or "")
                    domain_count = int(result.get("domain_count") or len(domains))
                    source["domains"] = domains if not domains_file else []
                    source["domains_file"] = domains_file
                    source["domain_count"] = domain_count
                    source["updated_at"] = now
                    source["error"] = ""
                else:
                    source["error"] = str(
                        result.get("error") or "Abruf fehlgeschlagen"
                    )[:180]
            candidate = dnsfmod.normalize_state(candidate)
            _write_state_json(DNS_FILTER_FILE, candidate)
            apply_result = dns_filter_apply()
            if not isinstance(apply_result, dict) or apply_result.get("ok") is False:
                if old_text is not None:
                    _write_state_text(DNS_FILTER_FILE, old_text)
                else:
                    DNS_FILTER_FILE.unlink(missing_ok=True)
                try:
                    _prune_dns_filter_source_files(current)
                except OSError:
                    pass
                raise HelperError(
                    str(
                        (apply_result or {}).get("error")
                        or "dns-filter-apply fehlgeschlagen"
                    )
                )
            try:
                _prune_dns_filter_source_files(candidate)
            except OSError:
                pass
            ok_count = int(job.get("sources_ok") or 0)
            fail_count = int(job.get("sources_failed") or 0)
            domains_loaded = int(job.get("domains_loaded") or 0)
            if fail_count and not ok_count:
                final_state = "error"
                message = f"Quellenabruf fehlgeschlagen: {fail_count} Fehler"
            else:
                final_state = "ok"
                message = (
                    f"Quellen aktualisiert: {ok_count} ok, {fail_count} Fehler, "
                    f"{domains_loaded} Domains geladen"
                )
            job.update(
                state=final_state,
                phase="done",
                finished_at=int(time.time()),
                message=message,
                current_source_id="",
                current_url="",
                current_bytes=0,
                current_total_bytes=0,
                retry_at=0,
                retry_in=0,
            )
            touch(True)
            return {"ok": final_state == "ok", "job": job}
        except Exception as exc:  # noqa: BLE001 - worker must always finish the job
            job.update(
                state="error",
                phase="done",
                finished_at=int(time.time()),
                message=str(exc)[:300],
                retry_at=0,
                retry_in=0,
            )
            try:
                _dns_filter_job_write(job)
            except OSError:
                pass
            return {"ok": False, "error": str(exc)}
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(lock_fd)
        except OSError:
            pass

def blocklist_update() -> dict:
    """Fetch all enabled blocklists, persist state and re-apply nftables."""
    old_text: str | None = None
    try:
        if BLOCKLISTS_FILE.exists():
            old_text = BLOCKLISTS_FILE.read_text(encoding="utf-8")
        raw = read_json(BLOCKLISTS_FILE, blmod.default_state())
        state = blmod.normalize_state(raw)
    except (OSError, HelperError, blmod.BlocklistError) as exc:
        return {"ok": False, "error": f"blocklists.json ungueltig: {exc}"}
    now = int(time.time())
    results: list[dict] = []
    updated = 0
    failed = 0
    for item in state["lists"]:
        entry = {
            "id": item["id"],
            "name": item["name"],
            "ok": True,
            "entries": len(item.get("entries") or []),
            "error": "",
        }
        if not item.get("enabled", True):
            entry["ok"] = False
            entry["error"] = "deaktiviert"
            results.append(entry)
            continue
        text, error = _fetch_blocklist_text(item["url"])
        if error or text is None:
            item["error"] = error[:240]
            failed += 1
            entry["ok"] = False
            entry["error"] = item["error"]
            results.append(entry)
            continue
        try:
            parsed = blmod.parse_blocklist(text, item["family"])
        except blmod.BlocklistError as exc:
            item["error"] = str(exc)[:240]
            failed += 1
            entry["ok"] = False
            entry["error"] = item["error"]
            results.append(entry)
            continue
        item["entries"] = parsed["entries"]
        item["skipped"] = parsed["skipped"]
        item["truncated"] = parsed["truncated"]
        item["error"] = ""
        item["updated_at"] = now
        updated += 1
        entry["entries"] = len(item["entries"])
        entry["skipped"] = parsed["skipped"]
        entry["truncated"] = parsed["truncated"]
        results.append(entry)
    try:
        normalized = blmod.normalize_state(state)
    except blmod.BlocklistError as exc:
        return {"ok": False, "error": f"Blocklisten-State ungueltig: {exc}"}
    try:
        write_file(
            BLOCKLISTS_FILE,
            json.dumps(normalized, indent=2, ensure_ascii=False) + "\n",
            0o600,
        )
        _chown_scutarius(BLOCKLISTS_FILE)
    except OSError as exc:
        return {"ok": False, "error": f"blocklists.json schreiben: {exc}"}

    def restore_state() -> None:
        try:
            if old_text is None:
                BLOCKLISTS_FILE.unlink(missing_ok=True)
            else:
                write_file(BLOCKLISTS_FILE, old_text, 0o600)
                _chown_scutarius(BLOCKLISTS_FILE)
        except OSError as exc:
            _log_net(f"BLOCKLIST rollback state failed: {exc}")

    result = apply_firewall()
    if not result.get("ok"):
        restore_state()
        try:
            apply_firewall()
        except Exception as exc:  # noqa: BLE001
            _log_net(f"BLOCKLIST rollback firewall failed: {exc}")
        return {"ok": False, "error": str(result.get("error") or "Firewall-Apply fehlgeschlagen")}
    return {
        "ok": True,
        "updated": updated,
        "failed": failed,
        "summary": blmod.summary(normalized),
        "results": results,
        "firewall": result,
    }


def geoip_update(mode: str = "all") -> dict:
    """Fetch selected country Geo-IP feeds, persist state and re-apply nftables.

    mode == "missing" only downloads selected countries that have no cached
    networks yet (used when saving Geo-IP settings).
    """
    old_text: str | None = None
    try:
        if GEOIP_FILE.exists():
            old_text = GEOIP_FILE.read_text(encoding="utf-8")
        raw = read_json(GEOIP_FILE, geomod.default_state())
        state = geomod.normalize_state(raw)
    except (OSError, HelperError, geomod.GeoIpError) as exc:
        return {"ok": False, "error": f"geoip.json ungueltig: {exc}"}
    if not state["countries"]:
        return {"ok": False, "error": "Keine Laender fuer den Geo-IP-Filter ausgewaehlt"}
    now = int(time.time())
    results: list[dict] = []
    updated = 0
    failed = 0
    for code in state["countries"]:
        feed = state["feeds"].setdefault(code, geomod.new_country_feed())
        if mode == "missing" and (feed.get("ipv4") or feed.get("ipv6")):
            results.append(
                {
                    "code": code,
                    "ok": not feed.get("error"),
                    "ipv4": len(feed.get("ipv4") or []),
                    "ipv6": len(feed.get("ipv6") or []),
                    "error": str(feed.get("error") or ""),
                    "skipped": True,
                }
            )
            continue
        errors: list[str] = []
        for family in geomod.FAMILIES:
            url = geomod.country_feed_url(code, family)
            text, error = _fetch_blocklist_text(url)
            if error or text is None:
                errors.append(f"{family}: {error or 'Download fehlgeschlagen'}")
                failed += 1
                continue
            try:
                entries = geomod.parse_country_feed(text, family)
            except geomod.GeoIpError as exc:
                errors.append(f"{family}: {exc}")
                failed += 1
                continue
            feed[family] = entries
            updated += 1
        feed["error"] = "; ".join(errors)[:240]
        if not errors or feed.get("ipv4") or feed.get("ipv6"):
            feed["updated_at"] = now
        results.append(
            {
                "code": code,
                "ok": not errors,
                "ipv4": len(feed.get("ipv4") or []),
                "ipv6": len(feed.get("ipv6") or []),
                "error": feed["error"],
            }
        )
    if updated:
        state["updated_at"] = now
    try:
        normalized = geomod.normalize_state(state)
    except geomod.GeoIpError as exc:
        return {"ok": False, "error": f"Geo-IP-State ungueltig: {exc}"}
    try:
        write_file(
            GEOIP_FILE,
            json.dumps(normalized, indent=2, ensure_ascii=False) + "\n",
            0o600,
        )
        _chown_scutarius(GEOIP_FILE)
    except OSError as exc:
        return {"ok": False, "error": f"geoip.json schreiben: {exc}"}

    def restore_state() -> None:
        try:
            if old_text is None:
                GEOIP_FILE.unlink(missing_ok=True)
            else:
                write_file(GEOIP_FILE, old_text, 0o600)
                _chown_scutarius(GEOIP_FILE)
        except OSError as exc:
            _log_net(f"GEOIP rollback state failed: {exc}")

    result = apply_firewall()
    if not result.get("ok"):
        restore_state()
        try:
            apply_firewall()
        except Exception as exc:  # noqa: BLE001
            _log_net(f"GEOIP rollback firewall failed: {exc}")
        return {"ok": False, "error": str(result.get("error") or "Firewall-Apply fehlgeschlagen")}
    return {
        "ok": True,
        "updated": updated,
        "failed": failed,
        "summary": geomod.summary(normalized),
        "results": results,
        "firewall": result,
    }


# --------------------------------------------------------------------------
# Phase 9: Monitoring (SNMP, remote syslog, webhook notifications)
# --------------------------------------------------------------------------
class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, "Redirect nicht erlaubt", headers, fp
        )


def _append_monitoring_log(message: str) -> None:
    _append_log_line(MONITORING_LOG_FILE, message)


def _deliver_webhook(cfg: dict, event: str, payload: dict, timeout: float = 5.0) -> dict:
    url = str(cfg.get("url") or "")
    if not url:
        return {"ok": False, "error": "Webhook-URL fehlt"}
    body = json.dumps(
        {
            "event": event,
            "time": int(time.time()),
            "host": "fw01",
            **payload,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "scutarius-monitoring/1.0",
        "Accept": "application/json, */*",
    }
    if cfg.get("secret"):
        headers["X-Scutarius-Secret"] = str(cfg["secret"])
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200) or 0)
            sample = resp.read(512).decode("utf-8", "replace")
        if 200 <= status < 300:
            return {"ok": True, "status": status, "response": sample[:200]}
        return {"ok": False, "status": status, "error": f"HTTP {status}"}
    except urllib.error.HTTPError as exc:
        return {
            "ok": False,
            "status": int(exc.code),
            "error": f"HTTP {exc.code}: {exc.reason}"[:200],
        }
    except urllib.error.URLError as exc:
        return {"ok": False, "error": f"Verbindung fehlgeschlagen: {exc.reason}"[:200]}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)[:200]}


def _send_webhook(event: str, payload: dict) -> dict:
    try:
        state = _load_monitoring_state()
    except HelperError as exc:
        _append_monitoring_log(f"webhook event={event} config-error={exc}")
        return {"ok": False, "error": str(exc)}
    cfg = state.get("webhook") or {}
    if (
        not cfg.get("enabled")
        or not cfg.get("url")
        or not (cfg.get("events") or {}).get(event)
    ):
        return {"ok": True, "skipped": True}
    res = _deliver_webhook(cfg, event, payload)
    _append_monitoring_log(
        f"webhook event={event} ok={int(bool(res.get('ok')))} "
        f"status={res.get('status', '-')} error={str(res.get('error') or '')[:160]}"
    )
    return res


def monitoring_status() -> dict:
    try:
        state = _load_monitoring_state()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "summary": monmod.summary(state),
        "services": {
            "snmpd": service_state("snmpd"),
            "rsyslog": service_state("rsyslog"),
        },
        "files": {
            "snmp": SNMP_CONF.exists(),
            "syslog": SYSLOG_CONF.exists(),
        },
    }


def webhook_test() -> dict:
    try:
        state = _load_monitoring_state()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    cfg = state["webhook"]
    if not cfg.get("enabled") or not cfg.get("url"):
        return {"ok": False, "error": "Webhook ist nicht aktiviert"}
    res = _deliver_webhook(cfg, "test", {"message": "scutarius Webhook-Test"})
    _append_monitoring_log(
        f"webhook event=test ok={int(bool(res.get('ok')))} "
        f"status={res.get('status', '-')} error={str(res.get('error') or '')[:160]}"
    )
    if not res.get("ok"):
        return {
            "ok": False,
            "error": "Webhook-Test fehlgeschlagen: " + str(res.get("error") or ""),
        }
    return {
        "ok": True,
        "status": res.get("status"),
        "response": res.get("response", ""),
    }


def monitoring_apply(payload: str = "{}") -> dict:
    try:
        params = _parse_json_payload(payload or "{}")
        previous: dict | None = None
        if isinstance(params.get("previous"), dict):
            try:
                previous = monmod.normalize_state(params["previous"])
            except monmod.MonitoringError:
                previous = None
        state = _load_monitoring_state()
        try:
            snmp_text = monmod.render_snmpd_conf(state)
            syslog_text = monmod.render_syslog_conf(state)
            current_snmp = (
                SNMP_CONF.read_text(encoding="utf-8") if SNMP_CONF.exists() else None
            )
            current_syslog = (
                SYSLOG_CONF.read_text(encoding="utf-8") if SYSLOG_CONF.exists() else None
            )
            suricata_old: str | None = None
            suricata_new: str | None = None
            if SURICATA_YAML.exists():
                suricata_old = SURICATA_YAML.read_text(encoding="utf-8")
                suricata_new = surmod.update_af_packet(
                    suricata_old,
                    surmod.live_capture_interfaces(),
                    monmod.syslog_bpf_filter(state),
                )
        except (monmod.MonitoringError, OSError, surmod.SuricataError) as exc:
            raise HelperError(str(exc)) from exc
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    syslog_desired = syslog_text if monmod.syslog_enabled(state) else None
    snmp_changed = current_snmp != snmp_text
    syslog_changed = current_syslog != syslog_desired
    suricata_changed = (
        suricata_old is not None
        and suricata_new is not None
        and suricata_new != suricata_old
    )
    if suricata_changed and suricata_new is not None:
        detail = _validate_suricata_yaml_text(suricata_new)
        if detail:
            return {"ok": False, "error": "Suricata-Syslog-Filter: " + detail}
    suricata_restart_needed = suricata_changed and _suricata_ids_active()
    new_sig = monmod.firewall_signature(state)
    if previous is not None:
        firewall_changed = monmod.firewall_signature(previous) != new_sig
    else:
        firewall_changed = bool(state["snmp"]["enabled"])
    summary = monmod.summary(state)
    if (
        not snmp_changed
        and not syslog_changed
        and not firewall_changed
        and not suricata_changed
    ):
        return {
            "ok": True,
            "changed": False,
            "snmpd_restarted": False,
            "rsyslog_restarted": False,
            "suricata_restarted": False,
            "firewall_updated": False,
            "summary": summary,
        }

    snap = _snapshot_paths([SNMP_CONF, SYSLOG_CONF, SURICATA_YAML])
    backup_dir = BACKUP_ROOT / (
        f"{monmod.BACKUP_PREFIX}{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(4)}"
    )
    try:
        backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        for path, data in snap.items():
            if data is not None:
                (backup_dir / path.name).write_bytes(data[0])
    except OSError as exc:
        return {"ok": False, "error": f"Ueberwachungs-Backup fehlgeschlagen: {exc}"}
    firewall_applied = False

    def rollback() -> None:
        try:
            _restore_paths(snap)
        except OSError as exc:
            _log_net(f"MONITORING rollback restore failed: {exc}")
        prev_eff = previous if previous is not None else monmod.default_state()
        if snmp_changed and Path("/usr/sbin/snmpd").exists():
            try:
                if prev_eff["snmp"]["enabled"]:
                    run(["systemctl", "reset-failed", "snmpd"], timeout=15)
                    run(["systemctl", "enable", "snmpd"], timeout=20)
                    run(["systemctl", "restart", "snmpd"], timeout=30)
                    _wait_unit("snmpd", 20)
                else:
                    run(["systemctl", "disable", "--now", "snmpd"], timeout=30)
            except Exception as exc:  # noqa: BLE001
                _log_net(f"MONITORING rollback snmpd failed: {exc}")
        if syslog_changed:
            try:
                if service_state("rsyslog") == "active":
                    run(["systemctl", "restart", "rsyslog"], timeout=30)
                    _wait_unit("rsyslog", 20)
            except Exception as exc:  # noqa: BLE001
                _log_net(f"MONITORING rollback rsyslog failed: {exc}")
        if suricata_restart_needed:
            try:
                ready, detail = _restart_suricata_ready(None)
                if not ready:
                    _log_net(
                        "MONITORING rollback suricata failed: " + detail
                    )
            except Exception as exc:  # noqa: BLE001
                _log_net(f"MONITORING rollback suricata failed: {exc}")
        if firewall_applied:
            try:
                result = apply_firewall(monitoring_state=prev_eff)
                if not result.get("ok"):
                    _log_net(
                        "MONITORING rollback firewall failed: "
                        + str(result.get("error") or "")[:200]
                    )
            except Exception as exc:  # noqa: BLE001
                _log_net(f"MONITORING rollback firewall failed: {exc}")

    try:
        SNMP_CONF.parent.mkdir(parents=True, exist_ok=True)
        write_file(SNMP_CONF, snmp_text, 0o640)
        try:
            shutil.chown(SNMP_CONF, "root", "Debian-snmp")
        except (OSError, LookupError):
            try:
                shutil.chown(SNMP_CONF, "root", "root")
            except (OSError, LookupError):
                pass
        suricata_restarted = False
        if suricata_changed and suricata_new is not None:
            write_file(SURICATA_YAML, suricata_new, 0o644)
            if suricata_restart_needed:
                ready, detail = _restart_suricata_ready(None)
                if not ready:
                    raise HelperError("Suricata-Syslog-Filter: " + detail)
                suricata_restarted = True
        SYSLOG_CONF.parent.mkdir(parents=True, exist_ok=True)
        if syslog_desired is not None:
            write_file(SYSLOG_CONF, syslog_desired, 0o644)
            try:
                shutil.chown(SYSLOG_CONF, "root", "root")
            except (OSError, LookupError):
                pass
        else:
            SYSLOG_CONF.unlink(missing_ok=True)
        if syslog_changed:
            proc = run(["rsyslogd", "-N1"], timeout=30)
            if proc.returncode != 0:
                raise HelperError(
                    "rsyslog-Konfiguration ungueltig: "
                    + (proc.stderr.strip() or proc.stdout.strip())[-400:]
                )
            if service_state("rsyslog") == "active":
                proc = run(["systemctl", "restart", "rsyslog"], timeout=30)
                if proc.returncode != 0 or not _wait_unit("rsyslog", 20):
                    raise HelperError(
                        "rsyslog-Restart fehlgeschlagen: "
                        + (proc.stderr.strip() or proc.stdout.strip())[:300]
                    )
        snmp_restarted = False
        if snmp_changed:
            if state["snmp"]["enabled"]:
                if not Path("/usr/sbin/snmpd").exists():
                    raise HelperError("snmpd ist nicht installiert")
                run(["systemctl", "reset-failed", "snmpd"], timeout=15)
                run(["systemctl", "enable", "snmpd"], timeout=20)
                proc = run(["systemctl", "restart", "snmpd"], timeout=30)
                if proc.returncode != 0 or not _wait_unit("snmpd", 20):
                    tail = ""
                    try:
                        tail = run(
                            ["journalctl", "-u", "snmpd", "-n", "5", "--no-pager"],
                            timeout=10,
                        ).stdout.strip()
                    except Exception:  # noqa: BLE001
                        pass
                    raise HelperError(
                        "snmpd startet nicht: "
                        + ((proc.stderr.strip() or proc.stdout.strip() or tail))[-400:]
                    )
                snmp_restarted = True
            else:
                run(["systemctl", "disable", "--now", "snmpd"], timeout=30)
                snmp_restarted = True
        if firewall_changed:
            firewall_applied = True
            result = apply_firewall(monitoring_state=state)
            if not result.get("ok"):
                raise HelperError(
                    "Firewall (SNMP-Freigaben) fehlgeschlagen: "
                    + str(result.get("error") or "")
                )
        return {
            "ok": True,
            "changed": True,
            "snmpd_restarted": snmp_restarted,
            "rsyslog_restarted": bool(syslog_changed and service_state("rsyslog") == "active"),
            "suricata_restarted": suricata_restarted,
            "firewall_updated": firewall_applied,
            "summary": summary,
        }
    except Exception as exc:  # noqa: BLE001
        rollback()
        return {
            "ok": False,
            "error": f"Ueberwachung konnte nicht angewendet werden: {exc}",
        }


# --------------------------------------------------------------------------
# Phase 10: Konfigurations-Backups (erstellen, listen, laden, wiederherstellen)
# --------------------------------------------------------------------------
def _bak_bool(value: object, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "on", "yes", "ja")


def _bak_specs(include_system: bool, include_secrets: bool) -> list[dict]:
    specs: list[dict] = []

    def add(source: Path, archive: str, mode: int, owner: str, group: str, restore: bool = True) -> None:
        sensitive = cfgmod.classify_sensitive(archive)
        if sensitive and not include_secrets:
            return
        specs.append(
            {
                "source": source,
                "archive": archive,
                "mode": mode,
                "owner": owner,
                "group": group,
                "sensitive": sensitive,
                "restore": restore,
            }
        )

    for name in cfgmod.STATE_FILES:
        add(STATE / name, f"state/{name}", 0o600, "scutarius", "scutarius", restore=name != "schema.json")
    add(STATE / "secret.key", "state/secret.key", 0o600, "scutarius", "scutarius")
    for archive, (source, mode, owner, group, _sensitive) in cfgmod.TLS_FILES.items():
        add(Path(source), archive, mode, owner, group)
    if CERT_STORE.is_dir():
        for entry in sorted(CERT_STORE.iterdir()):
            if not entry.is_dir() or not cfgmod.CERT_ID_RE.fullmatch(entry.name):
                continue
            for filename in sorted(cfgmod.CERT_FILES):
                add(entry / filename, f"certificates/{entry.name}/{filename}", 0o600, "root", "root")
    if PKI_CA_DIR.is_dir():
        for filename in ("ca.crt", "ca.key", "ca.crl", "index.txt", "serial", "ca.cnf"):
            add(PKI_CA_DIR / filename, f"pki/ca/{filename}", 0o600, "root", "root")
    if PKI_ISSUED_DIR.is_dir():
        for entry in sorted(PKI_ISSUED_DIR.iterdir()):
            if not entry.is_dir() or not re.fullmatch(r"[a-f0-9]{12}", entry.name):
                continue
            for filename in ("cert.pem", "key.pem", "req.csr"):
                add(entry / filename, f"pki/issued/{entry.name}/{filename}", 0o600, "root", "root")
    try:
        acme_state = _load_acme_state()
        acme_domain = acmemod.primary_domain(acme_state)
    except Exception:  # noqa: BLE001
        acme_domain = ""
    if acme_domain:
        live_dir = Path(acmemod.live_dir(acme_domain))
        for filename in ("fullchain.pem", "privkey.pem", "cert.pem", "chain.pem"):
            add(live_dir / filename, f"acme/live/{acme_domain}/{filename}", 0o600 if filename == "privkey.pem" else 0o644, "root", "root")
    if include_system:
        for path in sorted(WG_DIR.glob("wg[0-9]*.conf")):
            archive = f"wireguard/{path.name}"
            if archive not in cfgmod.SYSTEM_FILES:
                add(path, archive, 0o600, "root", "root")
        for path in sorted(WG_DIR.glob("wg[0-9]*.key")):
            archive = f"wireguard/{path.name}"
            if archive not in cfgmod.SYSTEM_FILES:
                add(path, archive, 0o600, "root", "root")
        for path in sorted(STATE.glob("wg-wg*.pub")):
            name = path.name[len("wg-"):-len(".pub")]
            archive = f"wireguard/{name}.pub"
            if archive not in cfgmod.SYSTEM_FILES:
                add(path, archive, 0o644, "scutarius", "scutarius")
        for archive, (source, mode, owner, group, _sensitive) in cfgmod.SYSTEM_FILES.items():
            add(
                Path(source),
                archive,
                mode,
                owner,
                group,
                restore=not archive.startswith("netplan/"),
            )
        for path in sorted(Path("/usr/local/sbin").glob("scutarius-script-*")):
            if path.is_file() and not path.is_symlink():
                add(path, f"scripts/{path.name}", 0o700, "root", "root", restore=False)
    return specs


def _bak_read_specs(specs: list[dict]) -> tuple[dict[str, bytes], list[str]]:
    files: dict[str, bytes] = {}
    missing: list[str] = []
    for spec in specs:
        source: Path = spec["source"]
        if not source.is_file():
            missing.append(spec["archive"])
            continue
        try:
            data = source.read_bytes()
        except OSError as exc:
            raise HelperError(f"Backup-Datei {source} nicht lesbar: {exc}") from exc
        if len(data) > cfgmod.MAX_FILE_BYTES:
            raise HelperError(f"Datei {source} zu gross fuer ein Backup")
        files[spec["archive"]] = data
    return files, missing


def _bak_schema_version() -> int:
    raw = read_json(STATE / "schema.json", None)
    if isinstance(raw, dict):
        try:
            version = int(raw.get("version") or 0)
        except (TypeError, ValueError):
            version = 0
        if version > 0:
            return version
    return int(migmod.CURRENT_SCHEMA)


def _bak_make_tar(files: dict[str, bytes], include_system: bool, include_secrets: bool) -> tuple[bytes, dict]:
    manifest = {
        "format_version": cfgmod.FORMAT_VERSION,
        "created_at": int(time.time()),
        "hostname": socket.gethostname(),
        "schema_version": _bak_schema_version(),
        "include_system": bool(include_system),
        "include_secrets": bool(include_secrets),
        "files": cfgmod.build_manifest_entries(files),
    }
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", compresslevel=6) as tar:
        manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        info = tarfile.TarInfo(cfgmod.MANIFEST_NAME)
        info.size = len(manifest_bytes)
        info.mtime = int(time.time())
        info.mode = 0o644
        tar.addfile(info, io.BytesIO(manifest_bytes))
        for path in sorted(files):
            data = files[path]
            info = tarfile.TarInfo(path)
            info.size = len(data)
            info.mtime = int(time.time())
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue(), manifest


def _bak_create_file(include_system: bool, include_secrets: bool) -> tuple[Path, dict, list[str]]:
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    specs = _bak_specs(include_system, include_secrets)
    files, missing = _bak_read_specs(specs)
    if not files:
        raise HelperError("Keine Backup-Dateien gefunden")
    payload, manifest = _bak_make_tar(files, include_system, include_secrets)
    if len(payload) > cfgmod.MAX_ARCHIVE_BYTES:
        raise HelperError("Backup waere zu gross (max. 12 MB)")
    filename = (
        f"{cfgmod.BACKUP_PREFIX}{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(4)}.tar.gz"
    )
    target = BACKUP_ROOT / filename
    tmp = BACKUP_ROOT / f".{filename}.tmp"
    tmp.write_bytes(payload)
    os.chmod(tmp, 0o600)
    try:
        shutil.chown(tmp, "root", "root")
    except (OSError, LookupError):
        pass
    os.replace(tmp, target)
    return target, cfgmod.summarize_manifest(manifest, files), missing


def config_backup_create(payload: str) -> dict:
    try:
        params = _parse_json_payload(payload or "{}")
        include_system = _bak_bool(params.get("include_system"), True)
        include_secrets = _bak_bool(params.get("include_secrets"), True)
        target, summary, missing = _bak_create_file(include_system, include_secrets)
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "id": target.name,
        "filename": target.name,
        "size": target.stat().st_size,
        "summary": summary,
        "skipped_missing": missing,
    }


def _load_backup_schedule() -> dict:
    raw = read_json(SCHEDULE_FILE, None)
    try:
        return cfgmod.normalize_schedule(raw if raw is not None else {})
    except cfgmod.BackupError as exc:
        raise HelperError(f"backup-schedule.json ungueltig: {exc}") from exc


def _save_backup_schedule(schedule: dict) -> None:
    SCHEDULE_FILE.parent.mkdir(parents=True, exist_ok=True)
    write_file(
        SCHEDULE_FILE,
        json.dumps(schedule, indent=2, ensure_ascii=False) + "\n",
        0o600,
    )
    try:
        shutil.chown(SCHEDULE_FILE, "scutarius", "scutarius")
    except (OSError, LookupError):
        pass


def _backup_timer_status() -> dict:
    timer = cfgmod.SCHEDULE_TIMER_NAME
    active_proc = run(["systemctl", "is-active", timer], timeout=15)
    enabled_proc = run(["systemctl", "is-enabled", timer], timeout=15)
    return {
        "timer": timer,
        "active": active_proc.stdout.strip() == "active",
        "enabled_state": enabled_proc.stdout.strip() or "unknown",
        "service_installed": BACKUP_SERVICE_UNIT.is_file(),
        "timer_installed": BACKUP_TIMER_UNIT.is_file(),
    }


def config_backup_status() -> dict:
    schedule_error = ""
    try:
        schedule = _load_backup_schedule()
    except HelperError as exc:
        schedule = cfgmod.default_schedule()
        schedule_error = str(exc)
    return {
        "ok": True,
        "schedule": schedule,
        "schedule_error": schedule_error,
        "backup_count": len(_bak_list_items()),
        **_backup_timer_status(),
    }


def config_backup_apply(payload: str) -> dict:
    try:
        params = _parse_json_payload(payload or "{}")
        raw_current = read_json(SCHEDULE_FILE, None)
        try:
            current = cfgmod.normalize_schedule(
                raw_current if isinstance(raw_current, dict) else {}
            )
        except cfgmod.BackupError:
            current = cfgmod.default_schedule()
        merged = dict(current)
        for key in (
            "enabled",
            "interval_hours",
            "retention_keep",
            "include_system",
            "include_secrets",
        ):
            if key in params:
                merged[key] = params[key]
        schedule = cfgmod.normalize_schedule(merged)
        units = cfgmod.render_schedule_units(schedule)
    except (HelperError, cfgmod.BackupError) as exc:
        return {"ok": False, "error": str(exc)}

    snap = _snapshot_paths([SCHEDULE_FILE, BACKUP_SERVICE_UNIT, BACKUP_TIMER_UNIT])
    timer = cfgmod.SCHEDULE_TIMER_NAME
    try:
        BACKUP_SERVICE_UNIT.parent.mkdir(parents=True, exist_ok=True)
        _write_root_bytes(BACKUP_SERVICE_UNIT, units["service"].encode("utf-8"), 0o644)
        _write_root_bytes(BACKUP_TIMER_UNIT, units["timer"].encode("utf-8"), 0o644)
        _save_backup_schedule(schedule)
        run(["systemctl", "daemon-reload"], timeout=30, check=True)
        if schedule["enabled"]:
            run(["systemctl", "enable", timer], timeout=30, check=True)
            run(["systemctl", "restart", timer], timeout=30, check=True)
        else:
            run(["systemctl", "disable", "--now", timer], timeout=30, check=True)
    except (OSError, HelperError) as exc:
        _restore_paths(snap)
        try:
            if SCHEDULE_FILE.exists():
                shutil.chown(SCHEDULE_FILE, "scutarius", "scutarius")
        except (OSError, LookupError):
            pass
        run(["systemctl", "daemon-reload"], timeout=30)
        if current.get("enabled") and BACKUP_TIMER_UNIT.exists():
            run(["systemctl", "enable", timer], timeout=30)
            run(["systemctl", "restart", timer], timeout=30)
        else:
            run(["systemctl", "disable", "--now", timer], timeout=30)
        return {"ok": False, "error": f"Backup-Zeitplan anwenden fehlgeschlagen: {exc}"}
    return {
        "ok": True,
        "schedule": schedule,
        **_backup_timer_status(),
    }


def config_backup_run() -> dict:
    try:
        schedule = _load_backup_schedule()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    if not schedule.get("enabled"):
        return {"ok": True, "skipped": True, "reason": "deaktiviert", "schedule": schedule}
    created = config_backup_create(
        json.dumps(
            {
                "include_system": schedule["include_system"],
                "include_secrets": schedule["include_secrets"],
            }
        )
    )
    now = int(time.time())
    if not created.get("ok"):
        detail = str(created.get("error") or "unbekannter Fehler")[:280]
        schedule["last_run"] = now
        schedule["last_error"] = f"Backup fehlgeschlagen: {detail}"
        try:
            _save_backup_schedule(schedule)
        except OSError as exc:
            return {
                "ok": False,
                "error": f"Backup fehlgeschlagen: {detail}; Status nicht speicherbar: {exc}",
            }
        return {"ok": False, "error": schedule["last_error"], "schedule": schedule}

    backup_id = str(created.get("id") or "")
    deleted: list[str] = []
    prune_error = ""
    try:
        victims = cfgmod.select_prune(_bak_list_items(), int(schedule["retention_keep"]))
        for filename in victims:
            _bak_path(filename).unlink(missing_ok=True)
            deleted.append(filename)
    except (HelperError, OSError) as exc:
        prune_error = str(exc)[:240]
    schedule["last_run"] = now
    schedule["last_backup"] = backup_id
    schedule["last_deleted"] = len(deleted)
    schedule["last_error"] = f"Aufraeumen fehlgeschlagen: {prune_error}" if prune_error else ""
    try:
        _save_backup_schedule(schedule)
    except OSError as exc:
        return {"ok": False, "error": f"Backup erstellt, aber Status nicht speicherbar: {exc}"}
    return {
        "ok": True,
        "id": backup_id,
        "filename": created.get("filename", backup_id),
        "size": created.get("size", 0),
        "summary": created.get("summary") or {},
        "deleted": deleted,
        "count": len(deleted),
        "prune_error": prune_error,
        "schedule": schedule,
    }


def _bak_manifest_summary(path: Path) -> tuple[dict | None, str]:
    try:
        with tarfile.open(path, mode="r:gz") as tar:
            member = None
            for candidate in tar.getmembers():
                name = candidate.name[2:] if candidate.name.startswith("./") else candidate.name
                if name == cfgmod.MANIFEST_NAME and candidate.isfile():
                    member = candidate
                    break
            if member is None:
                return None, "manifest.json fehlt"
            handle = tar.extractfile(member)
            if handle is None:
                return None, "manifest.json nicht lesbar"
            manifest = json.loads(handle.read().decode("utf-8"))
        if not isinstance(manifest, dict):
            return None, "manifest.json ist korrupt"
        empty_files = {str(e.get("path")): b"" for e in (manifest.get("files") or []) if isinstance(e, dict)}
        return cfgmod.summarize_manifest(manifest, empty_files), ""
    except Exception as exc:  # noqa: BLE001
        return None, str(exc)[:200]


def _bak_list_items() -> list[dict]:
    items: list[dict] = []
    if not BACKUP_ROOT.is_dir():
        return items
    sort_keys: dict[str, tuple[int, str]] = {}
    for path in BACKUP_ROOT.glob(f"{cfgmod.BACKUP_PREFIX}*.tar.gz"):
        if not cfgmod.is_backup_id(path.name) or not path.is_file():
            continue
        try:
            stat = path.stat()
        except OSError:
            continue
        summary, error = _bak_manifest_summary(path)
        item = {
            "id": path.name,
            "filename": path.name,
            "size": int(stat.st_size),
            "mtime": int(stat.st_mtime),
            "valid": summary is not None and not error,
            "error": error,
            "summary": summary or {},
        }
        if summary:
            item["created_at"] = summary.get("created_at")
            item["schema_version"] = summary.get("schema_version")
            item["hostname"] = summary.get("hostname")
            item["sensitive_files"] = summary.get("sensitive_files")
        sort_keys[path.name] = (int(stat.st_mtime_ns), path.name)
        items.append(item)
    items.sort(key=lambda entry: sort_keys.get(str(entry.get("id")), (0, "")), reverse=True)
    return items


def config_backup_list() -> dict:
    return {"ok": True, "backups": _bak_list_items()}


def _bak_path(backup_id: str) -> Path:
    value = str(backup_id or "").strip()
    if not cfgmod.is_backup_id(value):
        raise HelperError("Ungueltige Backup-ID")
    return BACKUP_ROOT / value


def config_backup_read(backup_id: str) -> dict:
    try:
        path = _bak_path(backup_id)
        if not path.is_file():
            return {"ok": False, "error": "Backup nicht gefunden"}
        data = path.read_bytes()
        validated = cfgmod.validate_tar_bytes(data, migmod.CURRENT_SCHEMA)
    except (HelperError, cfgmod.BackupError, OSError) as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "id": path.name,
        "filename": path.name,
        "size": len(data),
        "content_b64": base64.b64encode(data).decode("ascii"),
        "summary": validated["summary"],
    }


def config_backup_delete(backup_id: str) -> dict:
    try:
        path = _bak_path(backup_id)
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    if not path.exists():
        return {"ok": False, "error": "Backup nicht gefunden"}
    try:
        path.unlink()
    except OSError as exc:
        return {"ok": False, "error": f"Backup konnte nicht geloescht werden: {exc}"}
    return {"ok": True, "deleted": path.name}


def config_backup_prune(payload: str) -> dict:
    try:
        params = _parse_json_payload(payload or "{}")
        keep_raw = params.get("keep", 10)
        keep = int(keep_raw)
    except (HelperError, TypeError, ValueError):
        return {"ok": False, "error": "keep muss eine ganze Zahl sein"}
    if keep < 0 or keep > 1000:
        return {"ok": False, "error": "keep muss zwischen 0 und 1000 liegen"}
    victims = cfgmod.select_prune(_bak_list_items(), keep)
    deleted: list[str] = []
    for filename in victims:
        try:
            _bak_path(filename).unlink(missing_ok=True)
            deleted.append(filename)
        except OSError as exc:
            return {"ok": False, "error": f"Backup {filename} konnte nicht geloescht werden: {exc}"}
    return {"ok": True, "keep": keep, "deleted": deleted, "count": len(deleted)}


def _bak_decode_payload(payload: str) -> tuple[dict, bytes]:
    params = _parse_json_payload(payload or "{}")
    encoded = str(params.get("content_b64") or "")
    if not encoded:
        raise HelperError("Kein Archiv angegeben")
    try:
        data = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise HelperError("Archiv ist kein gueltiges Base64") from exc
    if len(data) > cfgmod.MAX_ARCHIVE_BYTES:
        raise HelperError("Archiv zu gross (max. 12 MB)")
    return params, data


def config_backup_inspect(payload: str) -> dict:
    try:
        _params, data = _bak_decode_payload(payload)
        validated = cfgmod.validate_tar_bytes(data, migmod.CURRENT_SCHEMA)
    except (HelperError, cfgmod.BackupError) as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "sha256": cfgmod.sha256_hex(data),
        "size": len(data),
        "summary": validated["summary"],
    }


def _bak_target(archive_path: str) -> dict | None:
    path = str(archive_path or "")
    if path.startswith("state/"):
        name = path[len("state/"):]
        return {
            "target": STATE / name,
            "mode": 0o600,
            "owner": "scutarius",
            "group": "scutarius",
            "restore": name != "schema.json",
        }
    if path in cfgmod.TLS_FILES:
        source, mode, owner, group, _sens = cfgmod.TLS_FILES[path]
        return {"target": Path(source), "mode": mode, "owner": owner, "group": group, "restore": True}
    if path.startswith("acme/live/"):
        bits = path.split("/")
        if len(bits) == 4 and bits[3] in ("fullchain.pem", "privkey.pem", "cert.pem", "chain.pem"):
            return {
                "target": Path(acmemod.LE_LIVE_DIR) / bits[2] / bits[3],
                "mode": 0o600 if bits[3] == "privkey.pem" else 0o644,
                "owner": "root",
                "group": "root",
                "restore": True,
            }
        return None
    if path.startswith("pki/ca/"):
        return {"target": PKI_CA_DIR / path[len("pki/ca/"):], "mode": 0o600, "owner": "root", "group": "root", "restore": True}
    if path.startswith("pki/issued/"):
        bits = path.split("/")
        if len(bits) == 4 and re.fullmatch(r"[a-f0-9]{12}", bits[2]) and bits[3] in ("cert.pem", "key.pem", "req.csr"):
            return {
                "target": PKI_ISSUED_DIR / bits[2] / bits[3],
                "mode": 0o600,
                "owner": "root",
                "group": "root",
                "restore": True,
            }
        return None
    if path.startswith("certificates/"):
        bits = path.split("/")
        if len(bits) == 3 and cfgmod.CERT_ID_RE.fullmatch(bits[1]) and bits[2] in cfgmod.CERT_FILES:
            return {
                "target": CERT_STORE / bits[1] / bits[2],
                "mode": 0o600,
                "owner": "root",
                "group": "root",
                "restore": True,
            }
        return None
    if path.startswith("wireguard/"):
        match = re.fullmatch(r"wireguard/(wg[0-9]{1,3})\.(conf|key|pub)", path)
        if match:
            name, kind = match.group(1), match.group(2)
            if kind == "conf":
                return {"target": WG_DIR / f"{name}.conf", "mode": 0o600, "owner": "root", "group": "root", "restore": True}
            if kind == "key":
                return {"target": WG_DIR / f"{name}.key", "mode": 0o600, "owner": "root", "group": "root", "restore": True}
            return {"target": STATE / f"wg-{name}.pub", "mode": 0o644, "owner": "scutarius", "group": "scutarius", "restore": True}
    if path in cfgmod.SYSTEM_FILES:
        source, mode, owner, group, _sens = cfgmod.SYSTEM_FILES[path]
        return {
            "target": Path(source),
            "mode": mode,
            "owner": owner,
            "group": group,
            "restore": cfgmod.is_restore_path(path),
        }
    return None


def _bak_snapshot(paths: list[Path]) -> dict[Path, tuple[bytes, int, int, int] | None]:
    snap: dict[Path, tuple[bytes, int, int, int] | None] = {}
    for path in paths:
        try:
            if path.is_file():
                stat = path.stat()
                snap[path] = (path.read_bytes(), stat.st_mode & 0o777, stat.st_uid, stat.st_gid)
            else:
                snap[path] = None
        except OSError:
            snap[path] = None
    return snap


def _bak_write_file(path: Path, data: bytes, mode: int, owner: str, group: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent == CERT_STORE or CERT_STORE in path.parents and path.parent.parent == CERT_STORE:
        try:
            shutil.chown(path.parent, "root", "root")
            os.chmod(path.parent, 0o700)
        except (OSError, LookupError):
            pass
    tmp = path.with_name(path.name + ".bak.tmp")
    tmp.write_bytes(data)
    os.chmod(tmp, mode)
    try:
        shutil.chown(tmp, owner, group)
    except (OSError, LookupError):
        pass
    os.replace(tmp, path)


def _bak_restore_snapshot(snap: dict[Path, tuple[bytes, int, int, int] | None]) -> None:
    for path, data in snap.items():
        if data is None:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
            continue
        raw, mode, uid, gid = data
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".bak.tmp")
        tmp.write_bytes(raw)
        os.chmod(tmp, mode)
        try:
            os.chown(tmp, uid, gid)
        except OSError:
            pass
        os.replace(tmp, path)


def _bak_apply_chain() -> tuple[bool, str]:
    steps = [
        ("scripts", lambda: scripts_apply()),
        ("dns-filter", lambda: dns_filter_apply()),
        ("monitoring", lambda: monitoring_apply("{}")),
        ("multiwan", lambda: multiwan_apply()),
        ("pbr", lambda: pbr_apply()),
        ("ntp", lambda: ntp_apply()),
        ("routing", lambda: routing_apply()),
        ("qos", lambda: qos_apply()),
        ("wireguard", lambda: apply_wireguard()),
        ("ipsec-psk", lambda: apply_psk()),
        ("ipsec-reload", lambda: ipsec_reload()),
        ("ocserv", lambda: ocserv_apply()),
        ("openvpn", lambda: openvpn_apply()),
        ("ipsec-s2s", lambda: ipsec_s2s_apply()),
        ("acme-deploy", lambda: acme_deploy() if _acme_live_domain(_load_acme_state()) else {"ok": True, "skipped": True}),
        ("suricata", lambda: suricata_apply()),
        ("firewall", lambda: apply_firewall()),
    ]
    for name, func in steps:
        try:
            result = func()
        except Exception as exc:  # noqa: BLE001
            return False, f"{name}: {exc}"
        if isinstance(result, dict) and result.get("ok") is False:
            return False, f"{name}: {result.get('error') or 'unbekannter Fehler'}"
    return True, ""


def config_backup_restore(payload: str) -> dict:
    try:
        params, data = _bak_decode_payload(payload)
        confirmed = params.get("confirm")
        if not (confirmed is True or str(confirmed or "").strip().lower() in ("yes", "on", "true", "1")):
            raise HelperError("Restore wurde nicht bestaetigt (confirm fehlt)")
        restore_secrets = _bak_bool(params.get("restore_secrets"), True)
        validated = cfgmod.validate_tar_bytes(data, migmod.CURRENT_SCHEMA)
    except (HelperError, cfgmod.BackupError) as exc:
        return {"ok": False, "error": str(exc)}
    files: dict[str, bytes] = validated["files"]
    manifest = validated["manifest"]
    summary = validated["summary"]

    planned: list[dict] = []
    for archive_path in sorted(files):
        if archive_path == cfgmod.MANIFEST_NAME:
            continue
        spec = _bak_target(archive_path)
        if spec is None:
            continue
        sensitive = cfgmod.classify_sensitive(archive_path)
        planned.append(
            {
                "archive": archive_path,
                "data": files[archive_path],
                "target": spec["target"],
                "mode": spec["mode"],
                "owner": spec["owner"],
                "group": spec["group"],
                "sensitive": sensitive,
                "restore_flag": bool(spec.get("restore", True)),
            }
        )
    to_write = [
        item
        for item in planned
        if item["restore_flag"] and (restore_secrets or not item["sensitive"])
    ]
    deferred = [item["archive"] for item in planned if not item["restore_flag"]]
    skipped_sensitive = [
        item["archive"]
        for item in planned
        if item["restore_flag"] and item["sensitive"] and not restore_secrets
    ]
    schema_archive = "state/schema.json"
    snap_targets: list[Path] = []
    seen_targets: set[Path] = set()
    for item in planned:
        target: Path = item["target"]
        if target not in seen_targets:
            seen_targets.add(target)
            snap_targets.append(target)
    if schema_archive in files:
        schema_target = STATE / "schema.json"
        if schema_target not in seen_targets:
            snap_targets.append(schema_target)
    try:
        pre_backup, _pre_summary, _missing = _bak_create_file(True, True)
    except HelperError as exc:
        return {"ok": False, "error": f"Pre-Restore-Backup fehlgeschlagen: {exc}"}
    snap = _bak_snapshot(snap_targets)

    def rollback(detail: str) -> dict:
        _bak_restore_snapshot(snap)
        ok2, err2 = _bak_apply_chain()
        note = f" | Rollback-Apply: {'ok' if ok2 else err2}"
        return {
            "ok": False,
            "error": f"Restore fehlgeschlagen ({detail}); Ausgangszustand wiederhergestellt ({pre_backup.name}){note}",
            "pre_backup": pre_backup.name,
        }

    try:
        for item in to_write:
            _bak_write_file(item["target"], item["data"], int(item["mode"]), str(item["owner"]), str(item["group"]))
        if schema_archive in files:
            _bak_write_file(STATE / "schema.json", files[schema_archive], 0o600, "scutarius", "scutarius")
        migrated_to = int(migmod.ensure_current(STATE))
        for candidate in list(STATE.glob("*.json")) + [STATE / "secret.key"]:
            if candidate.is_file():
                try:
                    shutil.chown(candidate, "scutarius", "scutarius")
                except (OSError, LookupError):
                    pass
        mig_backups = STATE / "migration-backups"
        if mig_backups.is_dir():
            for root, dirs, names in os.walk(mig_backups):
                try:
                    shutil.chown(root, "scutarius", "scutarius")
                except (OSError, LookupError):
                    pass
                for dirname in dirs:
                    try:
                        shutil.chown(os.path.join(root, dirname), "scutarius", "scutarius")
                    except (OSError, LookupError):
                        pass
                for filename in names:
                    try:
                        shutil.chown(os.path.join(root, filename), "scutarius", "scutarius")
                    except (OSError, LookupError):
                        pass
        if any(str(item["archive"]).startswith("systemd/") for item in to_write):
            run(["systemctl", "daemon-reload"], timeout=30)
    except Exception as exc:  # noqa: BLE001
        return rollback(str(exc))
    ok_chain, chain_error = _bak_apply_chain()
    if not ok_chain:
        return rollback(chain_error)
    warnings = list(summary.get("warnings") or [])
    if "netplan/60-scutarius.yaml" in files:
        warnings.append("Netplan-Datei wurde mitgesichert, aber nicht direkt angewendet (Interfaces-Seite pruefen)")
    if any(str(item["archive"]).startswith("tls/") for item in to_write) or any(
        str(item["archive"]) == "state/config.json" for item in to_write
    ):
        warnings.append("TLS/Management-Einstellungen werden erst nach scutarius-Neustart voll wirksam")
    if "state/backup-schedule.json" in files:
        warnings.append(
            "Backup-Zeitplan wurde wiederhergestellt; Systemd-Timer im System-Tab Backup erneut anwenden"
        )
    return {
        "ok": True,
        "pre_backup": pre_backup.name,
        "restored_files": len(to_write),
        "skipped_sensitive": skipped_sensitive,
        "deferred_files": deferred,
        "schema_version": migrated_to,
        "summary": summary,
        "warnings": warnings,
    }


# --------------------------------------------------------------------------
# Phase 11: Multi-WAN (Failover / Balance, Policy-Routing)
# --------------------------------------------------------------------------
def _mw_interface_names() -> list[str]:
    names = set(_known_network_interfaces())
    raw = read_json(INTERFACES_FILE, None)
    if isinstance(raw, dict):
        for item in raw.get("interfaces") or []:
            if isinstance(item, dict) and item.get("name"):
                names.add(str(item["name"]).strip().lower())
    try:
        for entry in Path("/sys/class/net").iterdir():
            if entry.name != "lo":
                names.add(entry.name.strip().lower())
    except OSError:
        pass
    names.discard("lo")
    return sorted(name for name in names if re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,14}", name))


def _load_multiwan_state() -> dict:
    raw = read_json(MULTIWAN_FILE, None)
    if raw is None:
        return mwmod.default_state()
    try:
        return mwmod.normalize_state(raw, _mw_interface_names())
    except mwmod.MultiwanError as exc:
        raise HelperError(f"multiwan.json ungueltig: {exc}") from exc


def _mw_runtime_data() -> dict:
    raw = read_json(MULTIWAN_RUNTIME_FILE, None)
    if not isinstance(raw, dict):
        raw = {}
    if not isinstance(raw.get("providers"), dict):
        raw["providers"] = {}
    return raw


def _mw_iface_ipv4(iface: str) -> str:
    proc = run(["ip", "-4", "-o", "addr", "show", "dev", iface, "scope", "global", "primary"], timeout=10)
    for line in (proc.stdout or "").splitlines():
        match = re.search(r"inet\s+(\d{1,3}(?:\.\d{1,3}){3})/", line)
        if match:
            return match.group(1)
    return ""


def _mw_probe(provider: dict) -> tuple[bool, float | None, str]:
    iface = str(provider["iface"])
    ptype = str(provider.get("probe_type") or "ping")
    timeout_ms = int(provider.get("probe_timeout_ms") or 1000)
    if ptype == "none":
        carrier = Path(f"/sys/class/net/{iface}/carrier")
        operstate = Path(f"/sys/class/net/{iface}/operstate")
        try:
            if carrier.exists() and carrier.read_text().strip() == "1":
                return True, 0.0, ""
            if operstate.exists() and operstate.read_text().strip() == "up":
                return True, 0.0, ""
        except OSError as exc:
            return False, None, str(exc)
        return False, None, "Link down"
    target = str(provider.get("probe_host") or provider.get("gateway") or "1.1.1.1")
    if ptype == "tcp":
        port = int(provider.get("probe_port") or 53)
        src = _mw_iface_ipv4(iface)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(max(0.1, timeout_ms / 1000.0))
        started = time.perf_counter()
        try:
            if src:
                sock.bind((src, 0))
            sock.connect((target, port))
            return True, round((time.perf_counter() - started) * 1000.0, 1), ""
        except OSError as exc:
            return False, None, str(exc)
        finally:
            try:
                sock.close()
            except OSError:
                pass
    # ping
    wait = max(1, int((timeout_ms + 999) // 1000))
    argv = ["/usr/bin/ping", "-n", "-c", "1", "-W", str(wait), "-I", iface, target]
    started = time.perf_counter()
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_ms / 1000.0 + 2)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return False, None, str(exc)[:200]
    latency_ms = round((time.perf_counter() - started) * 1000.0, 1)
    if proc.returncode == 0:
        match = re.search(r"time[=<]([\d.]+)\s*ms", proc.stdout or "")
        if match:
            latency_ms = float(match.group(1))
        return True, latency_ms, ""
    lines = [line.strip() for line in ((proc.stdout or "") + (proc.stderr or "")).splitlines() if line.strip()]
    return False, None, (lines[-1] if lines else f"ping exit {proc.returncode}")[:200]


def _mw_source_ifaces(state: dict) -> list[str]:
    provider_ifaces = {str(p["iface"]) for p in state.get("providers") or []}
    result: list[str] = []
    raw = read_json(INTERFACES_FILE, None)
    zones = {}
    if isinstance(raw, dict):
        zones = raw.get("zones") or {}
        for item in raw.get("interfaces") or []:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip().lower()
            zone = str(item.get("zone") or "")
            if not name or name == "lo" or name in provider_ifaces:
                continue
            if (zones.get(zone) or {}).get("outbound"):
                if name not in result:
                    result.append(name)
    try:
        wg_names = [item["name"] for item in config().get("wg_interfaces") or []]
    except Exception:  # noqa: BLE001
        wg_names = ["wg0"]
    known = _mw_interface_names()
    for wg_name in wg_names:
        if wg_name in known and wg_name not in result and wg_name not in provider_ifaces:
            result.append(wg_name)
    if "wg0" in known and "wg0" not in result and "wg0" not in provider_ifaces:
        result.append("wg0")
    return result


def _mw_render_and_run(state: dict, healthy_ids: set[str] | None) -> dict:
    sources = _mw_source_ifaces(state)
    try:
        extra_exempt_nets = _ipsec_policy_nets_from_state(_load_ipsec_state())
    except HelperError:
        extra_exempt_nets = []
    text = mwmod.render_apply_script(
        state, healthy_ids, sources, extra_exempt_nets=extra_exempt_nets
    )
    snap = _snapshot_paths([MULTIWAN_SCRIPT, MULTIWAN_UNIT, MULTIWAN_TIMER])
    try:
        write_file(MULTIWAN_SCRIPT, text, 0o755)
        try:
            shutil.chown(MULTIWAN_SCRIPT, "root", "root")
        except (OSError, LookupError):
            pass
        write_file(MULTIWAN_UNIT, MULTIWAN_SERVICE_TEXT, 0o644)
        write_file(MULTIWAN_TIMER, MULTIWAN_TIMER_TEXT, 0o644)
        proc = run(["systemctl", "daemon-reload"], timeout=30)
        if proc.returncode != 0:
            raise HelperError("systemctl daemon-reload fehlgeschlagen: " + (proc.stderr.strip() or proc.stdout.strip())[:300])
        proc = run(["systemctl", "enable", "--now", MULTIWAN_TIMER_NAME], timeout=30)
        if proc.returncode != 0:
            raise HelperError("Multi-WAN-Timer nicht aktivierbar: " + (proc.stderr.strip() or proc.stdout.strip())[:300])
        proc = run([str(MULTIWAN_SCRIPT)], timeout=60)
        if proc.returncode != 0:
            raise HelperError(
                "Multi-WAN-Skript fehlgeschlagen: "
                + (proc.stderr.strip() or proc.stdout.strip())[-600:]
            )
        return {"ok": True, "sources": sources}
    except Exception as exc:  # noqa: BLE001
        _restore_paths(snap)
        try:
            run(["systemctl", "daemon-reload"], timeout=30)
        except Exception:  # noqa: BLE001
            pass
        raise HelperError(str(exc)) from exc


def _mw_probe_all(state: dict, force: bool) -> tuple[dict, set[str], int]:
    runtime = _mw_runtime_data()
    entries = runtime["providers"]
    now = time.time()
    healthy: set[str] = set()
    checked = 0
    for provider in state.get("providers") or []:
        if not provider.get("enabled", True):
            continue
        pid = provider["id"]
        entry = entries.get(pid) if isinstance(entries.get(pid), dict) else {}
        try:
            last_check = float(entry.get("last_check") or 0)
        except (TypeError, ValueError):
            last_check = 0.0
        if not force and entry.get("status") in ("up", "down") and last_check and now - last_check < int(provider["probe_interval_s"]):
            if entry.get("status") == "up":
                healthy.add(pid)
            continue
        checked += 1
        ok, latency, error = _mw_probe(provider)
        status = "up" if ok else "down"
        if ok:
            healthy.add(pid)
        new_entry = {
            **entry,
            "status": status,
            "latency_ms": latency,
            "last_check": int(now),
            "last_error": error or "",
            "failures": 0 if ok else int(entry.get("failures") or 0) + 1,
        }
        if str(entry.get("status") or "unknown") != status:
            new_entry["last_change"] = int(now)
        entries[pid] = new_entry
    desired = {str(p["id"]) for p in state.get("providers") or []}
    runtime["providers"] = {key: value for key, value in entries.items() if key in desired}
    return runtime, healthy, checked


def multiwan_apply() -> dict:
    try:
        state = _load_multiwan_state()
        runtime, healthy, _checked = _mw_probe_all(state, True)
        result = _mw_render_and_run(state, healthy)
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    signature = list(mwmod.selection_signature(state, healthy))
    runtime["signature"] = [signature[0], [list(item) for item in signature[1]], list(signature[2])]
    runtime["last_run"] = int(time.time())
    try:
        _write_private_json(MULTIWAN_RUNTIME_FILE, runtime)
    except OSError as exc:
        return {"ok": False, "error": f"Multi-WAN-Runtime nicht schreibbar: {exc}"}
    active = mwmod.effective_providers(state, healthy)
    return {
        "ok": True,
        "mode": state.get("mode"),
        "providers": len(state.get("providers") or []),
        "healthy": len(healthy),
        "active": [p["id"] for p in active],
        "sources": result.get("sources") or [],
    }


def multiwan_run(force: bool = False) -> dict:
    try:
        state = _load_multiwan_state()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    runtime, healthy, checked = _mw_probe_all(state, force)
    signature = list(mwmod.selection_signature(state, healthy))
    sig_value = [signature[0], [list(item) for item in signature[1]], sorted(signature[2])]
    previous_sig = runtime.get("signature")
    changed = previous_sig != sig_value or not MULTIWAN_SCRIPT.exists()
    applied = False
    if changed:
        try:
            _mw_render_and_run(state, healthy)
            applied = True
        except HelperError as exc:
            return {"ok": False, "error": str(exc)}
    runtime["signature"] = sig_value
    runtime["last_run"] = int(time.time())
    try:
        _write_private_json(MULTIWAN_RUNTIME_FILE, runtime)
    except OSError as exc:
        return {"ok": False, "error": f"Multi-WAN-Runtime nicht schreibbar: {exc}"}
    active = mwmod.effective_providers(state, healthy)
    return {
        "ok": True,
        "checked": checked,
        "healthy": len(healthy),
        "active": [p["id"] for p in active],
        "applied": applied,
    }


def multiwan_status() -> dict:
    try:
        state = _load_multiwan_state()
        summary = mwmod.summary(state)
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "summary": summary,
        "runtime": _mw_runtime_data(),
        "services": {
            "timer": service_state(MULTIWAN_TIMER_NAME),
            "service": service_state(MULTIWAN_SERVICE_NAME),
        },
        "script_exists": MULTIWAN_SCRIPT.exists(),
    }


# --------------------------------------------------------------------------
# Phase 13: PKI (CA/CSR/Zertifikate) + IPsec Site-to-Site
# --------------------------------------------------------------------------
def _load_pki_state() -> dict:
    raw = read_json(PKI_FILE, None)
    if raw is None:
        return pkimod.default_state()
    try:
        return pkimod.normalize_state(raw)
    except pkimod.PkiError as exc:
        raise HelperError(f"pki.json ungueltig: {exc}") from exc


def _save_pki_state(state: dict) -> None:
    write_file(PKI_FILE, json.dumps(state, ensure_ascii=False, indent=2) + "\n", 0o600)
    try:
        shutil.chown(PKI_FILE, "scutarius", "scutarius")
    except (OSError, LookupError):
        pass


def _pki_ensure_dirs() -> None:
    for path in (PKI_DIR, PKI_CA_DIR, PKI_CA_DIR / "newcerts", PKI_ISSUED_DIR):
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            shutil.chown(path, "root", "root")
        except (OSError, LookupError):
            pass
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
    index = PKI_CA_DIR / "index.txt"
    if not index.exists():
        index.write_text("", encoding="utf-8")
        os.chmod(index, 0o600)
    serial = PKI_CA_DIR / "serial"
    if not serial.exists():
        serial.write_text("1000\n", encoding="utf-8")
        os.chmod(serial, 0o600)
    write_file(PKI_CA_DIR / "ca.cnf", pkimod.render_ca_config(pkimod.PKI_DIR), 0o644)


def _pki_cert_info(path: Path) -> dict:
    info = _cert_openssl_info(path)
    proc = run(["openssl", "x509", "-in", str(path), "-noout", "-serial"], timeout=15)
    serial = ""
    if proc.returncode == 0:
        match = re.search(r"serial=([0-9A-Fa-f]+)", proc.stdout or "")
        if match:
            serial = match.group(1)
    return {**info, "serial": serial}


def _pki_ca_exists() -> bool:
    return (PKI_CA_DIR / "ca.crt").is_file() and (PKI_CA_DIR / "ca.key").is_file()


def pki_status() -> dict:
    try:
        state = _load_pki_state()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    ca_info = _pki_cert_info(PKI_CA_DIR / "ca.crt") if _pki_ca_exists() else {}
    certs = []
    for record in state.get("certificates") or []:
        entry_dir = PKI_ISSUED_DIR / record["id"]
        certs.append(
            {
                **record,
                "cert_exists": (entry_dir / "cert.pem").is_file(),
                "key_exists": (entry_dir / "key.pem").is_file(),
                "csr_exists": (entry_dir / "req.csr").is_file(),
            }
        )
    return {
        "ok": True,
        "summary": pkimod.summary(state),
        "ca": state.get("ca"),
        "ca_info": ca_info,
        "ca_exists": _pki_ca_exists(),
        "crl_exists": (PKI_CA_DIR / "ca.crl").is_file(),
        "certificates": certs,
    }


def pki_ca_create(payload: str) -> dict:
    try:
        params = _parse_json_payload(payload or "{}")
        cn = pkimod._text(params.get("common_name") or "fw01 CA", "CA-Common-Name", 253, required=True)
        if "/" in cn or "=" in cn:
            raise HelperError("CA-Common-Name darf kein / oder = enthalten")
        days = int(params.get("days") or 3650)
        if not 1 <= days <= 36500:
            raise HelperError("CA-Gueltigkeit muss zwischen 1 und 36500 Tagen liegen")
        key_bits = int(params.get("key_bits") or 4096)
        if key_bits not in (2048, 3072, 4096):
            raise HelperError("CA-Schluesselbits muessen 2048, 3072 oder 4096 sein")
    except (HelperError, pkimod.PkiError, TypeError, ValueError) as exc:
        return {"ok": False, "error": str(exc)}
    if _pki_ca_exists():
        return {"ok": False, "error": "CA existiert bereits"}
    try:
        _pki_ensure_dirs()
        proc = run(
            [
                "openssl", "req", "-x509", "-newkey", f"rsa:{key_bits}", "-sha256",
                "-days", str(days), "-nodes",
                "-keyout", str(PKI_CA_DIR / "ca.key"),
                "-out", str(PKI_CA_DIR / "ca.crt"),
                "-subj", f"/CN={cn}",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            ],
            timeout=180,
        )
        if proc.returncode != 0:
            raise HelperError("CA-Erstellung fehlgeschlagen: " + (proc.stderr.strip() or proc.stdout.strip())[-800:])
        for name in ("ca.key",):
            os.chmod(PKI_CA_DIR / name, 0o600)
        state = _load_pki_state()
        state["ca"] = {
            "common_name": cn,
            "days": days,
            "key_bits": key_bits,
            "created_at": int(time.time()),
        }
        _save_pki_state(state)
    except (HelperError, OSError) as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "ca": state["ca"], "info": _pki_cert_info(PKI_CA_DIR / "ca.crt")}


def _pki_san_addext(sans: list[str]) -> str:
    value = ",".join(sans)
    return f"subjectAltName={value}" if value else ""


def _pki_sign(work_dir: Path, csr_path: Path, cert_path: Path, sans: list[str], cert_type: str, days: int) -> None:
    ext_path = work_dir / "ext.cnf"
    write_file(ext_path, pkimod.render_extensions(cert_type, sans), 0o644)
    proc = run(
        [
            "openssl", "ca", "-batch", "-config", str(PKI_CA_DIR / "ca.cnf"),
            "-in", str(csr_path), "-out", str(cert_path),
            "-days", str(days), "-extensions", "usr_cert", "-extfile", str(ext_path), "-notext",
        ],
        timeout=60,
    )
    if proc.returncode != 0:
        raise HelperError("Zertifikat signieren fehlgeschlagen: " + ((proc.stderr or "") + (proc.stdout or "")).strip()[-1000:])
    verify = run(["openssl", "verify", "-CAfile", str(PKI_CA_DIR / "ca.crt"), str(cert_path)], timeout=30)
    if verify.returncode != 0 or "OK" not in (verify.stdout or ""):
        raise HelperError("Zertifikat-Verifikation fehlgeschlagen: " + (verify.stderr.strip() or verify.stdout.strip())[-500:])


def pki_issue(payload: str) -> dict:
    try:
        params = _parse_json_payload(payload or "{}")
        mode = str(params.get("mode") or "direct").strip().lower()
        if mode not in ("direct", "csr-create", "csr-sign"):
            raise HelperError("Modus muss direct, csr-create oder csr-sign sein")
        state = _load_pki_state()
        existing = None
        existing_id = str(params.get("id") or "").strip().lower()
        if existing_id:
            existing = next((c for c in state["certificates"] if c["id"] == existing_id), None)
            if existing is None:
                raise HelperError("Zertifikat nicht gefunden")
        name = pkimod._text(params.get("name") if params.get("name") is not None else (existing or {}).get("name"), "Zertifikatsname", 64, required=True)
        if any(c["name"].casefold() == name.casefold() and c["id"] != existing_id for c in state["certificates"]):
            raise HelperError(f"Zertifikatsname {name!r} existiert bereits")
        cn_raw = params.get("cn") if params.get("cn") is not None else (existing or {}).get("cn")
        cn = pkimod.normalize_cn(cn_raw)
        cert_type = str(params.get("type") or (existing or {}).get("type") or "server").strip().lower()
        if cert_type not in pkimod.CERT_TYPES:
            raise HelperError("Ungueltiger Zertifikatstyp")
        days = int(params.get("days") or (existing or {}).get("days") or 825)
        if not 1 <= days <= 3650:
            raise HelperError("Gueltigkeit muss zwischen 1 und 3650 Tagen liegen")
        sans = pkimod.normalize_sans(params.get("sans") if params.get("sans") is not None else (existing or {}).get("sans") or [])
        if not sans:
            sans = pkimod.default_sans_for_cn(cn)
        key_bits = int(params.get("key_bits") or 2048)
        if key_bits not in (2048, 3072, 4096):
            raise HelperError("Schluesselbits muessen 2048, 3072 oder 4096 sein")
        if not _pki_ca_exists():
            raise HelperError("Keine CA vorhanden - zuerst CA erstellen")
        _pki_ensure_dirs()
    except (HelperError, pkimod.PkiError, TypeError, ValueError) as exc:
        return {"ok": False, "error": str(exc)}

    cert_id = existing_id or uuid.uuid4().hex[:12]
    target_dir = PKI_ISSUED_DIR / cert_id
    work_dir = PKI_ISSUED_DIR / f".{cert_id}.work"
    try:
        if work_dir.exists():
            shutil.rmtree(work_dir)
        work_dir.mkdir(parents=True, mode=0o700)
        csr_path = work_dir / "req.csr"
        cert_path = work_dir / "cert.pem"
        key_path = work_dir / "key.pem"
        record = {
            "id": cert_id,
            "name": name,
            "cn": cn,
            "sans": sans,
            "type": cert_type,
            "days": days,
            "created_at": int(time.time()) if not existing else int(existing.get("created_at") or time.time()),
            "serial": "",
            "fingerprint_sha256": "",
            "subject": "",
            "issuer": "",
            "not_before": "",
            "not_after": "",
            "status": "active",
            "revoked_at": 0,
            "has_key": False,
            "source": "issued",
        }
        if mode == "direct":
            record["source"] = "direct"
            adv = _pki_san_addext(sans)
            cmd = [
                "openssl", "req", "-newkey", f"rsa:{key_bits}", "-nodes",
                "-keyout", str(key_path), "-out", str(csr_path), "-subj", f"/CN={cn}",
            ]
            if adv:
                cmd += ["-addext", adv]
            proc = run(cmd, timeout=180)
            if proc.returncode != 0:
                raise HelperError("Schluessel/CSR erzeugen fehlgeschlagen: " + (proc.stderr.strip() or proc.stdout.strip())[-800:])
            record["has_key"] = True
            _pki_sign(work_dir, csr_path, cert_path, sans, cert_type, days)
        elif mode == "csr-create":
            record["source"] = "csr-create"
            record["status"] = "csr-pending"
            adv = _pki_san_addext(sans)
            cmd = [
                "openssl", "req", "-newkey", f"rsa:{key_bits}", "-nodes",
                "-keyout", str(key_path), "-out", str(csr_path), "-subj", f"/CN={cn}",
            ]
            if adv:
                cmd += ["-addext", adv]
            proc = run(cmd, timeout=180)
            if proc.returncode != 0:
                raise HelperError("CSR-Erstellung fehlgeschlagen: " + (proc.stderr.strip() or proc.stdout.strip())[-800:])
            record["has_key"] = True
        else:  # csr-sign
            record["source"] = "csr-sign"
            if existing is not None:
                stored_csr = target_dir / "req.csr"
                if not stored_csr.is_file():
                    raise HelperError("Gespeicherte CSR fehlt fuer dieses Zertifikat")
                shutil.copy2(stored_csr, csr_path)
                if (target_dir / "key.pem").is_file():
                    record["has_key"] = True
            else:
                csr_pem = pkimod.validate_pem(params.get("csr_pem"), "csr", "CSR")
                csr_path.write_text(csr_pem, encoding="utf-8")
                os.chmod(csr_path, 0o600)
            _pki_sign(work_dir, csr_path, cert_path, sans, cert_type, days)
            if existing is not None and (target_dir / "key.pem").is_file():
                shutil.copy2(target_dir / "key.pem", key_path)
                record["has_key"] = True
        if cert_path.is_file():
            info = _pki_cert_info(cert_path)
            record.update(
                {
                    "serial": info.get("serial") or "",
                    "fingerprint_sha256": info.get("fingerprint_sha256") or "",
                    "subject": info.get("subject") or "",
                    "issuer": info.get("issuer") or "",
                    "not_before": info.get("not_before") or "",
                    "not_after": info.get("not_after") or "",
                    "status": "active",
                }
            )
        for file_path in work_dir.iterdir():
            if file_path.is_file():
                try:
                    os.chmod(file_path, 0o600)
                except OSError:
                    pass
        if target_dir.exists():
            shutil.rmtree(target_dir)
        os.rename(work_dir, target_dir)
        try:
            os.chmod(target_dir, 0o700)
        except OSError:
            pass
        if existing is not None:
            state["certificates"] = [record if c["id"] == cert_id else c for c in state["certificates"]]
        else:
            state["certificates"].append(record)
        _save_pki_state(state)
        return {"ok": True, "certificate": record, "mode": mode}
    except (HelperError, pkimod.PkiError, OSError) as exc:
        shutil.rmtree(work_dir, ignore_errors=True)
        return {"ok": False, "error": str(exc)}


def pki_revoke(payload: str) -> dict:
    try:
        params = _parse_json_payload(payload or "{}")
        cert_id = str(params.get("id") or "").strip().lower()
        reason = str(params.get("reason") or "keyCompromise").strip()
        if reason not in ("keyCompromise", "superseded", "cessationOfOperation", "unspecified"):
            raise HelperError("Ungueltiger Widerrufsgrund")
        state = _load_pki_state()
        record = next((c for c in state["certificates"] if c["id"] == cert_id), None)
        if record is None:
            raise HelperError("Zertifikat nicht gefunden")
        if record.get("status") == "revoked":
            raise HelperError("Zertifikat ist bereits widerrufen")
        cert_path = PKI_ISSUED_DIR / cert_id / "cert.pem"
        if not cert_path.is_file():
            raise HelperError("Zertifikatsdatei fehlt (CSR-pending kann nicht widerrufen werden)")
        _pki_ensure_dirs()
        proc = run(
            ["openssl", "ca", "-config", str(PKI_CA_DIR / "ca.cnf"), "-revoke", str(cert_path), "-crl_reason", reason],
            timeout=60,
        )
        if proc.returncode != 0:
            raise HelperError("Widerruf fehlgeschlagen: " + ((proc.stderr or "") + (proc.stdout or "")).strip()[-800:])
        proc = run(
            ["openssl", "ca", "-config", str(PKI_CA_DIR / "ca.cnf"), "-gencrl", "-out", str(PKI_CA_DIR / "ca.crl")],
            timeout=60,
        )
        if proc.returncode != 0:
            raise HelperError("CRL-Erstellung fehlgeschlagen: " + ((proc.stderr or "") + (proc.stdout or "")).strip()[-800:])
        try:
            os.chmod(PKI_CA_DIR / "ca.crl", 0o644)
        except OSError:
            pass
        record["status"] = "revoked"
        record["revoked_at"] = int(time.time())
        _save_pki_state(state)
        return {"ok": True, "certificate": record}
    except (HelperError, OSError) as exc:
        return {"ok": False, "error": str(exc)}


def pki_read(payload: str) -> dict:
    try:
        params = _parse_json_payload(payload or "{}")
        kind = str(params.get("kind") or "cert").strip().lower()
        cert_id = str(params.get("id") or "").strip().lower()
        if kind == "ca":
            path = PKI_CA_DIR / "ca.crt"
            filename = "fw01-ca.crt"
        elif kind == "ca-key":
            path = PKI_CA_DIR / "ca.key"
            filename = "fw01-ca.key"
        elif kind in ("cert", "key", "csr"):
            if not re.fullmatch(r"[a-f0-9]{12}", cert_id):
                raise HelperError("Ungueltige Zertifikats-ID")
            filename_map = {"cert": "cert.pem", "key": "key.pem", "csr": "req.csr"}
            path = PKI_ISSUED_DIR / cert_id / filename_map[kind]
            filename = f"{cert_id}-{filename_map[kind]}"
        else:
            raise HelperError("Ungueltige Download-Art")
        if not path.is_file():
            raise HelperError("Datei nicht gefunden")
        content = path.read_text(encoding="utf-8")
        return {"ok": True, "filename": filename, "content": content, "kind": kind, "id": cert_id}
    except (HelperError, OSError) as exc:
        return {"ok": False, "error": str(exc)}


def pki_assign(payload: str) -> dict:
    try:
        params = _parse_json_payload(payload or "{}")
        cert_id = str(params.get("id") or "").strip().lower()
        target_kind = str(params.get("target") or "").strip().lower()
        if target_kind not in ("gui", "ocserv"):
            raise HelperError("Ziel muss gui oder ocserv sein")
        state = _load_pki_state()
        record = next((c for c in state["certificates"] if c["id"] == cert_id), None)
        if record is None or record.get("status") != "active":
            raise HelperError("Nur aktive Zertifikate koennen zugewiesen werden")
        cert_path = PKI_ISSUED_DIR / cert_id / "cert.pem"
        key_path = PKI_ISSUED_DIR / cert_id / "key.pem"
        if not cert_path.is_file() or not key_path.is_file():
            raise HelperError("Zertifikat oder privater Schluessel fehlt")
        cert_data = cert_path.read_bytes()
        key_data = key_path.read_bytes()
        if target_kind == "gui":
            tls_dir = STATE / "tls"
            tls_dir.mkdir(parents=True, exist_ok=True)
            _bak_write_file(tls_dir / "cert.pem", cert_data, 0o644, "scutarius", "scutarius")
            _bak_write_file(tls_dir / "key.pem", key_data, 0o600, "scutarius", "scutarius")
            scheduled = _restart_scutarius_detached(f"pki-{secrets.token_hex(4)}", 2)
            return {"ok": True, "target": target_kind, "restart_scheduled": bool(scheduled)}
        _bak_write_file(OCSERV_CERT, cert_data, 0o640, "root", "ocserv")
        _bak_write_file(OCSERV_KEY, key_data, 0o640, "root", "ocserv")
        result = ocserv_apply()
        if not isinstance(result, dict) or result.get("ok") is False:
            raise HelperError("OpenConnect-Apply fehlgeschlagen: " + str((result or {}).get("error") or ""))
        return {"ok": True, "target": target_kind}
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}


def _load_ipsec_state(cert_ids: set[str] | None = None) -> dict:
    raw = read_json(STATE / "ipsec.json", None)
    if raw is None:
        return s2smod.default_state()
    try:
        return s2smod.normalize_state(raw, cert_ids)
    except s2smod.S2sError as exc:
        raise HelperError(f"ipsec.json ungueltig: {exc}") from exc


def _resolve_ipsec_remote(host: str) -> str:
    text = str(host or "").strip()
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(text, None, socket.AF_INET, socket.SOCK_DGRAM)
    except OSError as exc:
        raise HelperError(f"Remote-Host {text!r} nicht als IPv4 aufloesbar: {exc}") from exc
    for info in infos:
        try:
            return str(ipaddress.IPv4Address(info[4][0]))
        except (IndexError, ValueError):
            continue
    raise HelperError(f"Remote-Host {text!r} nicht als IPv4 aufloesbar")


def _ipsec_underlay_local(remote_ip: str, cfg: dict) -> str:
    proc = run(["ip", "-4", "route", "get", remote_ip], timeout=10)
    if proc.returncode == 0:
        match = re.search(r"\bsrc\s+(\S+)", proc.stdout)
        if match:
            try:
                return str(ipaddress.IPv4Address(match.group(1)))
            except ValueError:
                pass
    wan = str(cfg.get("wan_if") or "wan0")
    proc = run(["ip", "-4", "-o", "addr", "show", "dev", wan], timeout=10)
    if proc.returncode == 0:
        match = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/", proc.stdout)
        if match:
            try:
                return str(ipaddress.IPv4Address(match.group(1)))
            except ValueError:
                pass
    raise HelperError(
        f"Keine lokale IPv4-Adresse fuer VTI (WAN {wan}, Remote {remote_ip})"
    )


def _managed_vti_interfaces() -> list[str]:
    proc = run(["ip", "-o", "link", "show"], timeout=15)
    names: list[str] = []
    for line in proc.stdout.splitlines():
        parts = line.split(": ", 2)
        if len(parts) < 2:
            continue
        name = parts[1].split("@", 1)[0].strip()
        if name.startswith("vti-") and name not in names:
            names.append(name)
    return names


def _ipsec_remove_vti_interfaces(strict: bool = True) -> None:
    for name in _managed_vti_interfaces():
        proc = run(["ip", "link", "del", "dev", name], timeout=15)
        if proc.returncode != 0 and strict:
            raise HelperError(
                f"VTI-Interface {name} konnte nicht entfernt werden: "
                + (proc.stderr.strip() or proc.stdout.strip())[:300]
            )


def _ipsec_reconcile_vti(state: dict, cfg: dict) -> list[dict]:
    _ipsec_remove_vti_interfaces(strict=True)
    active: list[dict] = []
    for conn in state.get("connections") or []:
        if not conn.get("enabled") or str(conn.get("mode") or "vti") != "vti":
            continue
        vti_if = str(conn.get("vti_if") or "")
        mark = int(conn.get("mark") or 0)
        if not vti_if or mark <= 0:
            raise HelperError(f"Verbindung {conn.get('name')}: VTI-Interface oder Mark fehlt")
        remote_ip = _resolve_ipsec_remote(str(conn.get("remote_host") or ""))
        local_ip = _ipsec_underlay_local(remote_ip, cfg)
        proc = run(
            [
                "ip", "link", "add", vti_if, "type", "vti",
                "local", local_ip, "remote", remote_ip, "key", str(mark),
            ],
            timeout=15,
        )
        if proc.returncode != 0:
            raise HelperError(
                f"VTI-Interface {vti_if} konnte nicht angelegt werden: "
                + (proc.stderr.strip() or proc.stdout.strip())[:300]
            )
        proc = run(["ip", "link", "set", "dev", vti_if, "up"], timeout=15)
        if proc.returncode != 0:
            raise HelperError(
                f"VTI-Interface {vti_if} konnte nicht aktiviert werden: "
                + (proc.stderr.strip() or proc.stdout.strip())[:300]
            )
        proc = run(
            ["sysctl", "-q", "-w", f"net.ipv4.conf.{vti_if}.disable_policy=1"],
            timeout=10,
        )
        if proc.returncode != 0:
            raise HelperError(
                f"disable_policy fuer {vti_if} konnte nicht gesetzt werden: "
                + (proc.stderr.strip() or proc.stdout.strip())[:300]
            )
        routes: list[str] = []
        for net in conn.get("remote_ts") or []:
            try:
                network = ipaddress.ip_network(str(net), strict=False)
            except ValueError:
                continue
            if network.version != 4 or network.prefixlen == 0:
                continue
            proc = run(
                ["ip", "route", "replace", str(network), "dev", vti_if],
                timeout=15,
            )
            if proc.returncode != 0:
                raise HelperError(
                    f"Route {network} ueber {vti_if} fehlgeschlagen: "
                    + (proc.stderr.strip() or proc.stdout.strip())[:300]
                )
            routes.append(str(network))
        active.append(
            {
                "vti_if": vti_if,
                "mark": mark,
                "local": local_ip,
                "remote": remote_ip,
                "routes": routes,
            }
        )
    return active


def ipsec_s2s_apply() -> dict:
    try:
        pki_state = _load_pki_state()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    cert_ids = {str(c["id"]) for c in pki_state.get("certificates") or []}
    records = {str(c["id"]): c for c in pki_state.get("certificates") or []}
    try:
        state = _load_ipsec_state(cert_ids)
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    desired_certs: dict[str, Path] = {}
    desired_keys: dict[str, Path] = {}
    for conn in state.get("connections") or []:
        if not conn.get("enabled"):
            continue
        for cert_id, is_local in ((conn.get("local_cert_id") or "", True), (conn.get("remote_cert_id") or "", False)):
            if not cert_id:
                continue
            record = records.get(cert_id)
            if record is None or record.get("status") != "active":
                return {"ok": False, "error": f"Verbindung {conn['name']}: Zertifikat {cert_id} ist nicht aktiv"}
            cert_path = PKI_ISSUED_DIR / cert_id / "cert.pem"
            if not cert_path.is_file():
                return {"ok": False, "error": f"Verbindung {conn['name']}: Zertifikatsdatei {cert_id} fehlt"}
            desired_certs[cert_id] = cert_path
            if is_local:
                key_path = PKI_ISSUED_DIR / cert_id / "key.pem"
                if not key_path.is_file():
                    return {"ok": False, "error": f"Verbindung {conn['name']}: privater Schluessel fuer {cert_id} fehlt"}
                desired_keys[cert_id] = key_path
    SWANCTL_CERT_DIR.mkdir(parents=True, exist_ok=True)
    SWANCTL_KEY_DIR.mkdir(parents=True, exist_ok=True)
    existing_certs = sorted(SWANCTL_CERT_DIR.glob("scutarius-*.crt"))
    existing_keys = sorted(SWANCTL_KEY_DIR.glob("scutarius-*.key"))
    snap = _snapshot_paths([S2S_CONF_FILE, S2S_SECRETS_FILE, *existing_certs, *existing_keys])
    written: list[Path] = []
    configured = _ipsec_configured_data(state)

    def rollback() -> None:
        _restore_paths(snap)
        for path in written:
            if path not in snap:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
        _ipsec_remove_vti_interfaces(strict=False)
        if configured:
            running, _error = _ensure_strongswan_running()
            if running:
                run(["swanctl", "--load-all"], timeout=60)
        else:
            _ensure_strongswan_stopped()

    cfg = config()
    try:
        write_file(S2S_CONF_FILE, s2smod.render_connections(state), 0o644)
        write_file(S2S_SECRETS_FILE, s2smod.render_secrets(state), 0o600)
        for cert_id, source in desired_certs.items():
            target = SWANCTL_CERT_DIR / f"scutarius-{cert_id}.crt"
            _bak_write_file(target, source.read_bytes(), 0o644, "root", "root")
            written.append(target)
        for cert_id, source in desired_keys.items():
            target = SWANCTL_KEY_DIR / f"scutarius-{cert_id}.key"
            _bak_write_file(target, source.read_bytes(), 0o600, "root", "root")
            written.append(target)
        for path in existing_certs:
            if path.name.removeprefix("scutarius-").removesuffix(".crt") not in desired_certs:
                path.unlink(missing_ok=True)
        for path in existing_keys:
            if path.name.removeprefix("scutarius-").removesuffix(".key") not in desired_keys:
                path.unlink(missing_ok=True)
        vti_active = _ipsec_reconcile_vti(state, cfg)
        if configured:
            running, run_error = _ensure_strongswan_running()
            if not running:
                raise HelperError(run_error)
            proc = run(["swanctl", "--load-all"], timeout=60)
            if proc.returncode != 0:
                raise HelperError("swanctl --load-all fehlgeschlagen: " + ((proc.stderr or "") + (proc.stdout or "")).strip()[-1000:])
        else:
            (SWANCTL_DIR / "10-psk.conf").unlink(missing_ok=True)
            _ensure_strongswan_stopped()
        fw_result = apply_firewall()
        if not fw_result.get("ok"):
            raise HelperError(
                "Firewall nach IPsec-Apply: " + str(fw_result.get("error") or "fehlgeschlagen")
            )
        home_result = _sync_suricata_home_net()
        if not home_result.get("ok"):
            raise HelperError(
                "Suricata HOME_NET: "
                + str(home_result.get("error") or "unbekannter Fehler")
            )
        multiwan_refreshed = False
        if MULTIWAN_UNIT.exists():
            try:
                mw_state = _load_multiwan_state()
                if mw_state.get("providers"):
                    runtime = _mw_runtime_data()
                    healthy = {
                        str(pid)
                        for pid, entry in (runtime.get("providers") or {}).items()
                        if isinstance(entry, dict) and str(entry.get("status") or "") == "up"
                    }
                    _mw_render_and_run(mw_state, healthy or None)
                    multiwan_refreshed = True
            except HelperError:
                multiwan_refreshed = False
        return {
            "ok": True,
            "active": configured,
            "ipsec_configured": configured,
            "connections": len(state.get("connections") or []),
            "enabled": sum(1 for c in state.get("connections") or [] if c.get("enabled")),
            "vti": [item["vti_if"] for item in vti_active],
            "vti_routes": sum(len(item["routes"]) for item in vti_active),
            "policy_connections": sum(
                1
                for c in state.get("connections") or []
                if c.get("enabled") and str(c.get("mode") or "vti") == "policy"
            ),
            "vti_details": vti_active,
            "multiwan_refreshed": multiwan_refreshed,
        }
    except Exception as exc:  # noqa: BLE001
        rollback()
        return {"ok": False, "error": f"Site-to-Site konnte nicht angewendet werden: {exc}"}


# --------------------------------------------------------------------------
# Phase 14: Let's Encrypt (ACME HTTP-01, Renewal, Deploy auf GUI/ocserv)
# --------------------------------------------------------------------------
def _load_acme_state() -> dict:
    raw = read_json(ACME_FILE, None)
    if raw is None:
        return acmemod.default_state()
    try:
        return acmemod.normalize_state(raw)
    except acmemod.AcmeError as exc:
        raise HelperError(f"acme.json ungueltig: {exc}") from exc


def _save_acme_state(state: dict) -> None:
    write_file(ACME_FILE, json.dumps(state, ensure_ascii=False, indent=2) + "\n", 0o600)
    try:
        shutil.chown(ACME_FILE, "scutarius", "scutarius")
    except (OSError, LookupError):
        pass


def _acme_update_runtime(**fields: object) -> dict:
    state = _load_acme_state()
    state.update(fields)
    _save_acme_state(state)
    return state


def _acme_live_domain(state: dict) -> str:
    primary = acmemod.primary_domain(state)
    if primary and (Path(acmemod.live_dir(primary)) / "fullchain.pem").is_file():
        return primary
    live_root = Path(acmemod.LE_LIVE_DIR)
    if live_root.is_dir():
        for entry in sorted(live_root.iterdir()):
            if entry.is_dir() and (entry / "fullchain.pem").is_file() and (entry / "privkey.pem").is_file():
                return entry.name
    return primary


def _acme_cert_info(state: dict) -> dict:
    domain = _acme_live_domain(state)
    if not domain:
        return {}
    cert_path = Path(acmemod.live_dir(domain)) / "fullchain.pem"
    if not cert_path.is_file():
        return {}
    info = _cert_openssl_info(cert_path)
    checkend = run(["openssl", "x509", "-noout", "-checkend", "0", "-in", str(cert_path)], timeout=15)
    info["valid"] = checkend.returncode == 0
    serial = run(["openssl", "x509", "-noout", "-serial", "-in", str(cert_path)], timeout=15)
    match = re.search(r"serial=([0-9A-Fa-f]+)", serial.stdout or "")
    info["serial"] = match.group(1) if match else ""
    info["domain"] = domain
    return info


def _acme_fingerprint(path: Path) -> str:
    if not path.is_file():
        return ""
    proc = run(["openssl", "x509", "-noout", "-fingerprint", "-sha256", "-in", str(path)], timeout=15)
    match = re.search(r"=([0-9A-F:]+)", proc.stdout or "")
    return match.group(1) if match else ""


def _acme_ensure_units() -> None:
    ACME_RENEW_SERVICE.parent.mkdir(parents=True, exist_ok=True)
    write_file(ACME_RENEW_SERVICE, ACME_RENEW_SERVICE_TEXT, 0o644)
    write_file(ACME_RENEW_TIMER, ACME_RENEW_TIMER_TEXT, 0o644)
    proc = run(["systemctl", "daemon-reload"], timeout=30)
    if proc.returncode != 0:
        raise HelperError("systemctl daemon-reload fehlgeschlagen: " + (proc.stderr.strip() or proc.stdout.strip())[:300])
    proc = run(["systemctl", "enable", "--now", ACME_RENEW_TIMER_NAME], timeout=30)
    if proc.returncode != 0:
        raise HelperError("ACME-Renewal-Timer nicht aktivierbar: " + (proc.stderr.strip() or proc.stdout.strip())[:300])


def _acme_input_http01_handles() -> list[str]:
    listing = run(["nft", "-a", "list", "chain", "inet", "fw", "input"], timeout=20)
    handles: list[str] = []
    for line in (listing.stdout or "").splitlines():
        if "acme-http01" in line:
            match = re.search(r"handle\s+(\d+)", line)
            if match:
                handles.append(match.group(1))
    return handles


def _acme_delete_input_http01_rules() -> None:
    for handle in _acme_input_http01_handles():
        run(["nft", "delete", "rule", "inet", "fw", "input", "handle", handle], timeout=20)


@contextmanager
def _acme_port80_rule():
    """Route TCP/80 to local certbot for HTTP-01 and restore previous state.

    Active DNAT rules matching TCP port 80 (user dstnat and legacy port
    forwards) are temporarily removed from the live `ip nat prerouting` chain
    and an accept rule for TCP/80 is inserted at the top of `inet fw input`.
    On exit the persistent firewall state is re-applied, which restores the
    original NAT rules exactly; no state files are modified.
    """
    info: dict = {
        "suspended": [],
        "suspended_count": 0,
        "input_rule": False,
        "restored": False,
        "restore_error": "",
    }
    listing = run(["nft", "-a", "list", "chain", "ip", "nat", "prerouting"], timeout=20)
    conflicts = (
        acmemod.parse_dnat_rules_for_port(listing.stdout or "", 80)
        if listing.returncode == 0
        else []
    )
    for entry in conflicts:
        proc = run(
            ["nft", "delete", "rule", "ip", "nat", "prerouting", "handle", entry["handle"]],
            timeout=20,
        )
        if proc.returncode == 0:
            info["suspended"].append(entry)
    info["suspended_count"] = len(info["suspended"])
    insert = run(
        [
            "nft", "insert", "rule", "inet", "fw", "input",
            "tcp", "dport", "80", "accept", 'comment "acme-http01"',
        ],
        timeout=20,
    )
    info["input_rule"] = insert.returncode == 0
    if info["suspended_count"]:
        _log_net(
            f"ACME HTTP-01: {info['suspended_count']} Port-80-DNAT-Regel(n) temporaer pausiert"
        )
    try:
        yield info
    finally:
        restored = False
        restore_error = ""
        try:
            result = apply_firewall()
            if isinstance(result, dict) and result.get("ok"):
                restored = True
            else:
                restore_error = str((result or {}).get("error") or "firewall-apply fehlgeschlagen")
        except Exception as exc:  # noqa: BLE001
            restore_error = str(exc)
        if not restored:
            # Fallback: remove the temporary accept rule and re-add saved DNAT rules.
            try:
                _acme_delete_input_http01_rules()
            except Exception as exc:  # noqa: BLE001
                restore_error += f"; input-cleanup: {exc}"
            for entry in reversed(info["suspended"]):
                add = run(
                    ["nft", "add", "rule", "ip", "nat", "prerouting"]
                    + shlex.split(entry["rule"]),
                    timeout=20,
                )
                if add.returncode != 0:
                    restore_error += "; dnat-restore: " + (add.stderr.strip() or add.stdout.strip())[:200]
            if info["input_rule"]:
                restored = not _acme_input_http01_handles()
        info["restored"] = restored
        info["restore_error"] = restore_error
        if info["suspended_count"]:
            _log_net(
                f"ACME HTTP-01: Port-80-DNAT restored={restored} "
                f"suspended={info['suspended_count']} error={restore_error[:200]}"
            )
        if restore_error and not restored:
            raise HelperError(f"Port-80-NAT-Wiederherstellung fehlgeschlagen: {restore_error[:500]}")


def _acme_run_certbot(args: list[str], label: str) -> dict:
    if shutil.which("certbot") is None and not Path("/usr/bin/certbot").exists():
        raise HelperError("certbot ist nicht installiert (Provisioning ausfuehren)")
    with _acme_port80_rule() as port80_info:
        proc = run(args, timeout=900)
    output = ((proc.stderr or "") + (proc.stdout or "")).strip()
    suspended = int(port80_info.get("suspended_count") or 0)
    if proc.returncode != 0:
        detail = output[-1200:]
        if suspended:
            detail += (
                f"\n(Hinweis: {suspended} Port-80-NAT-Regel(n) wurden waehrend der "
                "Pruefung pausiert und danach wiederhergestellt.)"
            )
        _acme_update_runtime(last_run=int(time.time()), last_error=f"{label}: {detail}"[:400])
        raise HelperError(f"{label} fehlgeschlagen: {detail}")
    return {
        "output": output[-2000:],
        "port80_suspended": suspended,
        "port80_restored": bool(port80_info.get("restored")),
    }


def _acme_deploy_internal() -> dict:
    state = _load_acme_state()
    domain = _acme_live_domain(state)
    if not domain:
        raise HelperError("Kein Let's-Encrypt-Zertifikat vorhanden (zuerst ausstellen)")
    live = Path(acmemod.live_dir(domain))
    fullchain = live / "fullchain.pem"
    privkey = live / "privkey.pem"
    if not fullchain.is_file() or not privkey.is_file():
        raise HelperError(f"Zertifikat-Dateien fehlen unter {live}")
    cert_data = fullchain.read_bytes()
    key_data = privkey.read_bytes()
    live_fp = _acme_fingerprint(fullchain)
    targets = state.get("targets") or {}
    deployed: list[str] = []
    skipped: list[str] = []
    restart_gui = False
    if targets.get("gui", True):
        gui_fp = _acme_fingerprint(STATE / "tls" / "cert.pem")
        if live_fp and gui_fp == live_fp:
            skipped.append("gui (bereits aktuell)")
        else:
            _bak_write_file(STATE / "tls" / "cert.pem", cert_data, 0o644, "scutarius", "scutarius")
            _bak_write_file(STATE / "tls" / "key.pem", key_data, 0o600, "scutarius", "scutarius")
            deployed.append("gui")
            restart_gui = True
    if targets.get("ocserv", True):
        oc_fp = _acme_fingerprint(OCSERV_CERT)
        if live_fp and oc_fp == live_fp:
            skipped.append("ocserv (bereits aktuell)")
        else:
            _bak_write_file(OCSERV_CERT, cert_data, 0o640, "root", "ocserv")
            _bak_write_file(OCSERV_KEY, key_data, 0o640, "root", "ocserv")
            result = ocserv_apply()
            if not isinstance(result, dict) or result.get("ok") is False:
                raise HelperError("ocserv-Apply fehlgeschlagen: " + str((result or {}).get("error") or ""))
            deployed.append("ocserv")
    if deployed:
        _acme_update_runtime(last_deploy=int(time.time()))
    if restart_gui:
        _restart_scutarius_detached(f"acme-{secrets.token_hex(4)}", 5)
    return {"ok": True, "domain": domain, "deployed": deployed, "skipped": skipped, "restart_gui": restart_gui}


def acme_apply() -> dict:
    try:
        state = _load_acme_state()
        _acme_ensure_units()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "summary": acmemod.summary(state, _acme_cert_info(state) or None)}


def acme_status() -> dict:
    try:
        state = _load_acme_state()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    cert_info = _acme_cert_info(state)
    return {
        "ok": True,
        "summary": acmemod.summary(state, cert_info or None),
        "cert_info": cert_info,
        "timer": service_state(ACME_RENEW_TIMER_NAME),
    }


def acme_issue() -> dict:
    try:
        state = _load_acme_state()
        acmemod.validate_issue_ready(state)
        _acme_ensure_units()
        result = _acme_run_certbot(acmemod.build_issue_args(state), "Ausstellung")
    except (HelperError, acmemod.AcmeError) as exc:
        return {"ok": False, "error": str(exc)}
    _acme_update_runtime(last_run=int(time.time()), last_error="")
    try:
        deployed = _acme_deploy_internal()
        deploy_note = deployed.get("deployed") or deployed.get("skipped") or []
    except HelperError as exc:
        return {"ok": False, "error": f"Zertifikat ausgestellt, Deploy fehlgeschlagen: {exc}"}
    return {
        "ok": True,
        "output": result.get("output", ""),
        "deployed": deploy_note,
        "port80_suspended": int(result.get("port80_suspended") or 0),
        "port80_restored": bool(result.get("port80_restored")),
    }


def acme_renew(payload: str = "{}") -> dict:
    try:
        params = _parse_json_payload(payload or "{}")
        dry_run = _bak_bool(params.get("dry_run"), False)
        state = _load_acme_state()
        _acme_ensure_units()
        if not _acme_live_domain(state):
            raise HelperError("Kein vorhandenes Zertifikat zum Erneuern (zuerst ausstellen)")
        result = _acme_run_certbot(acmemod.build_renew_args(state, dry_run), "Erneuerung")
    except (HelperError, acmemod.AcmeError) as exc:
        return {"ok": False, "error": str(exc)}
    _acme_update_runtime(last_run=int(time.time()), last_error="")
    deployed: dict | None = None
    if not dry_run:
        try:
            deployed = _acme_deploy_internal()
        except HelperError as exc:
            return {"ok": False, "error": f"Erneuerung ok, Deploy fehlgeschlagen: {exc}"}
    return {
        "ok": True,
        "dry_run": dry_run,
        "output": result.get("output", ""),
        "deploy": deployed,
        "port80_suspended": int(result.get("port80_suspended") or 0),
        "port80_restored": bool(result.get("port80_restored")),
    }


def acme_deploy() -> dict:
    try:
        return _acme_deploy_internal()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}


# --------------------------------------------------------------------------
# Phase 15: Policy-Based Routing (Regeln -> Provider-/Gateway-Tabellen)
# --------------------------------------------------------------------------
def _load_pbr_state() -> dict:
    raw = read_json(PBR_FILE, None)
    if raw is None:
        return pbrmod.default_state()
    try:
        mw = _load_multiwan_state()
        provider_ids = {str(p["id"]) for p in mw.get("providers") or []}
        return pbrmod.normalize_state(raw, provider_ids, _mw_interface_names())
    except (pbrmod.PbrError, HelperError) as exc:
        raise HelperError(f"pbr.json ungueltig: {exc}") from exc


def _pbr_runtime() -> dict:
    raw = read_json(PBR_RUNTIME_FILE, None)
    return raw if isinstance(raw, dict) else {}


def pbr_apply() -> dict:
    try:
        state = _load_pbr_state()
        mw_state = _load_multiwan_state()
        providers_by_id = {str(p["id"]): p for p in mw_state.get("providers") or []}
        # Ensure provider tables exist before referencing them.
        if providers_by_id and (mw_state.get("providers") or []):
            mw_result = multiwan_apply()
            if not mw_result.get("ok"):
                raise HelperError("Multi-WAN-Vorbereitung fehlgeschlagen: " + str(mw_result.get("error") or ""))
        text = pbrmod.render_apply_script(state, providers_by_id)
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    snap = _snapshot_paths([PBR_SCRIPT, PBR_UNIT])
    try:
        write_file(PBR_SCRIPT, text, 0o755)
        try:
            shutil.chown(PBR_SCRIPT, "root", "root")
        except (OSError, LookupError):
            pass
        write_file(PBR_UNIT, PBR_SERVICE_TEXT, 0o644)
        proc = run(["systemctl", "daemon-reload"], timeout=30)
        if proc.returncode != 0:
            raise HelperError("daemon-reload fehlgeschlagen: " + (proc.stderr.strip() or proc.stdout.strip())[:300])
        proc = run(["systemctl", "enable", "scutarius-pbr.service"], timeout=30)
        if proc.returncode != 0:
            raise HelperError("scutarius-pbr.service nicht aktivierbar: " + (proc.stderr.strip() or proc.stdout.strip())[:300])
        proc = run([str(PBR_SCRIPT)], timeout=120)
        if proc.returncode != 0:
            raise HelperError("PBR-Skript fehlgeschlagen: " + (proc.stderr.strip() or proc.stdout.strip())[-800:])
        runtime = {"last_run": int(time.time()), "rules": len(state.get("rules") or []), "enabled": sum(1 for r in state.get("rules") or [] if r.get("enabled", True))}
        _write_private_json(PBR_RUNTIME_FILE, runtime)
        return {"ok": True, "summary": pbrmod.summary(state)}
    except Exception as exc:  # noqa: BLE001
        _restore_paths(snap)
        try:
            run(["systemctl", "daemon-reload"], timeout=30)
            if PBR_SCRIPT.exists():
                run([str(PBR_SCRIPT)], timeout=60)
        except Exception:  # noqa: BLE001
            pass
        return {"ok": False, "error": f"Policy-Routing konnte nicht angewendet werden: {exc}"}


def pbr_status() -> dict:
    try:
        state = _load_pbr_state()
        mw_state = _load_multiwan_state()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    proc = run(["ip", "rule", "show"], timeout=15)
    return {
        "ok": True,
        "summary": pbrmod.summary(state),
        "runtime": _pbr_runtime(),
        "providers": [
            {"id": p["id"], "name": p["name"], "iface": p["iface"], "table_id": p["table_id"], "enabled": p.get("enabled", True)}
            for p in mw_state.get("providers") or []
        ],
        "service": service_state("scutarius-pbr.service"),
        "script_exists": PBR_SCRIPT.exists(),
        "ip_rules": (proc.stdout or "")[:4000],
    }


# --------------------------------------------------------------------------
# Phase 18: Dynamic DNS
# --------------------------------------------------------------------------
def _load_ddns_state() -> dict:
    raw = read_json(DDNS_FILE, None)
    if raw is None:
        return ddnsmod.default_state()
    try:
        return ddnsmod.normalize_state(raw)
    except ddnsmod.DdnsError as exc:
        raise HelperError(f"ddns.json ungueltig: {exc}") from exc


def _ddns_runtime() -> dict:
    raw = read_json(DDNS_RUNTIME_FILE, None)
    return raw if isinstance(raw, dict) else {}


def _ddns_ensure_units() -> None:
    DDNS_SERVICE.parent.mkdir(parents=True, exist_ok=True)
    write_file(DDNS_SERVICE, DDNS_SERVICE_TEXT, 0o644)
    write_file(DDNS_TIMER, DDNS_TIMER_TEXT, 0o644)
    proc = run(["systemctl", "daemon-reload"], timeout=30)
    if proc.returncode != 0:
        raise HelperError("systemctl daemon-reload fehlgeschlagen: " + (proc.stderr.strip() or proc.stdout.strip())[:300])
    proc = run(["systemctl", "enable", "--now", DDNS_TIMER_NAME], timeout=30)
    if proc.returncode != 0:
        raise HelperError("DDNS-Timer nicht aktivierbar: " + (proc.stderr.strip() or proc.stdout.strip())[:300])


def _ddns_current_ip(entry: dict) -> str:
    iface = str(entry.get("interface") or "")
    if iface:
        proc = run(["ip", "-4", "-o", "addr", "show", "dev", iface], timeout=10)
        if proc.returncode != 0:
            raise HelperError(f"Interface {iface} nicht gefunden")
        match = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/", proc.stdout or "")
        if not match:
            raise HelperError(f"Keine IPv4-Adresse auf {iface}")
        try:
            address = ipaddress.ip_address(match.group(1))
        except ValueError as exc:
            raise HelperError(f"Ungueltige IPv4-Adresse auf {iface}") from exc
        if address.is_loopback or address.is_link_local:
            raise HelperError(f"Keine verwendbare IPv4-Adresse auf {iface}")
        return str(address)
    proc = run(
        [
            "curl", "-fsS", "--max-time", "15", "--proto", "=http,https",
            "-A", "scutarius-ddns/1.0", str(entry.get("ip_url") or ""),
        ],
        timeout=25,
    )
    if proc.returncode != 0:
        detail = ddnsmod.redact((proc.stderr or proc.stdout or "").strip(), entry) or "curl-Fehler"
        raise HelperError("IP-Ermittlung fehlgeschlagen: " + detail)
    text = (proc.stdout or "").strip()
    try:
        address = ipaddress.ip_address(text)
    except ValueError as exc:
        raise HelperError("IP-URL lieferte keine gueltige Adresse: " + ddnsmod.redact(text[:80], entry)) from exc
    if address.is_loopback or address.is_link_local:
        raise HelperError("IP-URL lieferte keine oeffentliche Adresse")
    return str(address)


def _ddns_update(entry: dict, ip: str) -> str:
    request = ddnsmod.build_update_request(entry, ip)
    cmd = [
        "curl", "-sS", "--max-time", "20", "--proto", "=http,https",
        "-A", "scutarius-ddns/1.0",
    ]
    if request.get("username"):
        cmd += ["-u", f"{request['username']}:{request.get('password', '')}"]
    cmd += ["-w", "\n%{http_code}", request["url"]]
    proc = run(cmd, timeout=30)
    output = proc.stdout or ""
    if proc.returncode != 0:
        detail = ddnsmod.redact((proc.stderr or output).strip(), entry) or "curl-Fehler"
        raise HelperError("Update-Anfrage fehlgeschlagen: " + detail)
    if "\n" in output:
        body, code = output.rsplit("\n", 1)
    else:
        body, code = output, ""
    body = body.strip()
    code = code.strip()
    if not code.isdigit():
        raise HelperError("Update-Anfrage lieferte keinen HTTP-Status")
    status = int(code)
    if not 200 <= status < 300:
        raise HelperError(f"Provider antwortete mit HTTP {status}: " + ddnsmod.redact(body[:200], entry))
    mode = request["mode"]
    if mode == "duckdns":
        if not body.upper().startswith("OK"):
            raise HelperError("DuckDNS lehnte das Update ab: " + (ddnsmod.redact(body[:120], entry) or "leere Antwort"))
    elif mode == "dyndns2":
        first = body.lower().split()[0] if body.split() else ""
        if first not in ("good", "nochg", "ok"):
            raise HelperError("DynDNS2 lehnte das Update ab: " + (ddnsmod.redact(body[:120], entry) or "leere Antwort"))
    elif mode == "ipv64":
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            status = str(parsed.get("status") or "").strip().lower()
            info = str(parsed.get("info") or "").strip().lower()
            if status != "success" or info not in ("good", "nochg"):
                detail = ddnsmod.redact(info or status or body[:120], entry)
                raise HelperError("IPv64.net lehnte das Update ab: " + detail[:160])
            return ddnsmod.redact(body[:200], entry) or f"IPv64.net {info}"
        first = body.lower().split()[0] if body.split() else ""
        if first not in ("good", "nochg"):
            raise HelperError("IPv64.net lehnte das Update ab: " + (ddnsmod.redact(body[:120], entry) or "leere Antwort"))
    return ddnsmod.redact(body[:200], entry) or f"HTTP {status}"


def ddns_apply() -> dict:
    try:
        state = _load_ddns_state()
        _ddns_ensure_units()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "summary": ddnsmod.summary(state),
        "timer": service_state(DDNS_TIMER_NAME),
    }


def ddns_run(payload: str = "{}") -> dict:
    try:
        params = _parse_json_payload(payload or "{}")
        force = _bak_bool(params.get("force"), False)
        only_id = str(params.get("id") or "").strip().lower()
        state = _load_ddns_state()
    except (HelperError, ddnsmod.DdnsError) as exc:
        return {"ok": False, "error": str(exc)}
    if only_id and ddnsmod.find_entry(state, only_id) is None:
        return {"ok": False, "error": "DDNS-Eintrag nicht gefunden"}
    runtime = _ddns_runtime()
    known_ids = {e["id"] for e in state["entries"]}
    raw_entries = runtime.get("entries")
    entries_runtime = {
        str(k): dict(v)
        for k, v in (raw_entries.items() if isinstance(raw_entries, dict) else [])
        if isinstance(v, dict) and str(k) in known_ids
    }
    now = int(time.time())
    checked = updated = skipped = failed = 0
    errors: list[str] = []
    for entry in state["entries"]:
        if only_id:
            if entry["id"] != only_id:
                continue
        elif not entry.get("enabled"):
            continue
        checked += 1
        rec = entries_runtime.get(entry["id"], {})
        rec["last_check"] = now
        try:
            ip = _ddns_current_ip(entry)
            if not force and rec.get("status") == "ok" and rec.get("ip") == ip:
                skipped += 1
                rec.update({"status": "ok", "ip": ip, "last_error": "", "message": "IP unveraendert - kein Update noetig"})
                entries_runtime[entry["id"]] = rec
                continue
            body = _ddns_update(entry, ip)
            updated += 1
            rec.update(
                {
                    "status": "ok",
                    "ip": ip,
                    "message": body,
                    "last_error": "",
                    "last_update": now,
                    "last_success": now,
                }
            )
        except (HelperError, ddnsmod.DdnsError, OSError) as exc:
            failed += 1
            message = ddnsmod.redact(str(exc), entry)
            rec.update({"status": "error", "last_error": message, "message": "", "last_update": now})
            errors.append(f"{entry['name']}: {message}")
        entries_runtime[entry["id"]] = rec
    new_runtime = {"last_run": now, "entries": entries_runtime}
    try:
        write_file(DDNS_RUNTIME_FILE, json.dumps(new_runtime, indent=2, ensure_ascii=False) + "\n", 0o600)
    except OSError as exc:
        return {"ok": False, "error": f"DDNS-Runtime nicht schreibbar: {exc}"}
    result = {
        "ok": True,
        "checked": checked,
        "updated": updated,
        "skipped": skipped,
        "failed": failed,
        "last_run": now,
    }
    if errors:
        result["errors"] = errors[:10]
    return result


def ddns_status() -> dict:
    try:
        state = _load_ddns_state()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "summary": ddnsmod.summary(state),
        "runtime": _ddns_runtime(),
        "timer": service_state(DDNS_TIMER_NAME),
    }


# --------------------------------------------------------------------------
# Phase 20: kernel static routes (main table, incl. default)
# --------------------------------------------------------------------------
def _load_kernel_routes_state() -> dict:
    raw = read_json(KERNEL_ROUTES_FILE, None)
    if raw is None:
        return kernmod.default_state()
    try:
        return kernmod.normalize_state(raw)
    except kernmod.KernelRoutesError as exc:
        raise HelperError(f"kernel-routes.json ungueltig: {exc}") from exc


def _kernel_routes_runtime() -> dict:
    raw = read_json(KERNEL_ROUTES_RUNTIME, None)
    if not isinstance(raw, dict):
        return {"applied": [], "last_run": 0}
    applied: list[dict] = []
    for item in raw.get("applied") or []:
        if not isinstance(item, dict):
            continue
        try:
            spec = {
                "family": str(item.get("family") or ""),
                "destination": str(item.get("destination") or ""),
                "gateway": str(item.get("gateway") or ""),
                "device": str(item.get("device") or ""),
                "metric": int(item.get("metric") or 0),
                "onlink": bool(item.get("onlink", False)),
            }
            kernmod.render_command(spec, "replace")
        except (kernmod.KernelRoutesError, TypeError, ValueError):
            continue
        applied.append(spec)
    try:
        last_run = int(raw.get("last_run") or 0)
    except (TypeError, ValueError):
        last_run = 0
    return {"applied": applied, "last_run": last_run}


def _kernel_routes_ensure_unit() -> None:
    KERNEL_ROUTES_UNIT.parent.mkdir(parents=True, exist_ok=True)
    write_file(KERNEL_ROUTES_UNIT, KERNEL_ROUTES_SERVICE_TEXT, 0o644)
    proc = run(["systemctl", "daemon-reload"], timeout=30)
    if proc.returncode != 0:
        raise HelperError("systemctl daemon-reload fehlgeschlagen: " + (proc.stderr.strip() or proc.stdout.strip())[:300])
    proc = run(["systemctl", "enable", KERNEL_ROUTES_SERVICE_NAME], timeout=30)
    if proc.returncode != 0:
        raise HelperError("scutarius-kernel-routes.service nicht aktivierbar: " + (proc.stderr.strip() or proc.stdout.strip())[:300])


def kernel_routes_run() -> dict:
    try:
        state = _load_kernel_routes_state()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    previous = _kernel_routes_runtime().get("applied") or []
    desired = [kernmod.route_spec(route) for route in state["routes"] if route.get("enabled")]
    for spec in desired:
        device = spec.get("device") or ""
        if device:
            check = run(["ip", "link", "show", "dev", device], timeout=10)
            if check.returncode != 0:
                return {"ok": False, "error": f"Interface {device} nicht gefunden"}
    applied: list[dict] = []
    try:
        for spec in desired:
            proc = run(kernmod.render_command(spec, "replace"), timeout=15)
            if proc.returncode != 0:
                detail = ((proc.stderr or "") + (proc.stdout or "")).strip()[-500:]
                raise HelperError(
                    f"Kernel-Route {spec['destination']} via {spec.get('gateway') or spec.get('device')} "
                    f"(Metrik {spec['metric']}): {detail or 'ip route replace fehlgeschlagen'}"
                )
            applied.append(spec)
    except (HelperError, kernmod.KernelRoutesError, OSError) as exc:
        for spec in reversed(applied):
            try:
                run(kernmod.render_command(spec, "del"), timeout=10)
            except Exception:  # noqa: BLE001
                pass
        for spec in previous:
            try:
                run(kernmod.render_command(spec, "replace"), timeout=15)
            except Exception:  # noqa: BLE001
                pass
        return {"ok": False, "error": str(exc)}
    desired_keys = {kernmod.spec_key(spec) for spec in desired}
    removed = 0
    for old in previous:
        if kernmod.spec_key(old) in desired_keys:
            continue
        proc = run(kernmod.render_command(old, "del"), timeout=10)
        if proc.returncode == 0:
            removed += 1
    runtime = {"last_run": int(time.time()), "applied": desired}
    try:
        write_file(KERNEL_ROUTES_RUNTIME, json.dumps(runtime, indent=2, ensure_ascii=False) + "\n", 0o600)
    except OSError as exc:
        return {"ok": False, "error": f"Kernel-Routen-Runtime nicht schreibbar: {exc}"}
    return {"ok": True, "applied": len(desired), "removed": removed, "routes": desired}


def kernel_routes_apply() -> dict:
    try:
        state = _load_kernel_routes_state()
        _kernel_routes_ensure_unit()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    result = kernel_routes_run()
    if not result.get("ok"):
        return result
    return {
        "ok": True,
        "summary": kernmod.summary(state),
        "service": service_state(KERNEL_ROUTES_SERVICE_NAME),
        "applied": result.get("applied", 0),
        "removed": result.get("removed", 0),
        "last_run": _kernel_routes_runtime().get("last_run", 0),
    }


def _kernel_routes_live(state: dict, runtime: dict | None = None) -> dict:
    runtime = runtime if isinstance(runtime, dict) else _kernel_routes_runtime()
    specs = [
        kernmod.route_spec(route)
        for route in state.get("routes") or []
        if isinstance(route, dict) and route.get("enabled", True)
    ]
    for spec in runtime.get("applied") or []:
        if isinstance(spec, dict) and spec not in specs:
            specs.append(spec)
    routes: list[dict] = []
    errors: list[str] = []
    for family, flag in (("ipv4", "-4"), ("ipv6", "-6")):
        try:
            proc = run(["ip", "-j", flag, "route", "show", "table", "main"], timeout=10)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{family}: {exc}")
            continue
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()[-300:]
            errors.append(f"{family}: {detail or 'ip route fehlgeschlagen'}")
            continue
        try:
            parsed = kernmod.parse_live_routes(proc.stdout, family)
        except kernmod.KernelRoutesError as exc:
            errors.append(f"{family}: {exc}")
            continue
        for route in parsed:
            route["managed"] = kernmod.live_route_is_managed(route, specs)
            routes.append(route)
    return {
        "routes": routes,
        "errors": errors,
        "counts": {
            "total": len(routes),
            "ipv4": sum(1 for r in routes if r.get("family") == "ipv4"),
            "ipv6": sum(1 for r in routes if r.get("family") == "ipv6"),
            "managed": sum(1 for r in routes if r.get("managed")),
            "unmanaged": sum(1 for r in routes if not r.get("managed")),
        },
    }


def kernel_routes_status() -> dict:
    try:
        state = _load_kernel_routes_state()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    runtime = _kernel_routes_runtime()
    return {
        "ok": True,
        "summary": kernmod.summary(state),
        "runtime": runtime,
        "service": service_state(KERNEL_ROUTES_SERVICE_NAME),
        "current": _kernel_routes_live(state, runtime),
    }


# --------------------------------------------------------------------------
# Phase 95: cluster (VRRP, config sync, lease/fail2ban sync, conntrackd)
# --------------------------------------------------------------------------
def _cluster_hostname() -> str:
    raw = read_json(CONFIG_FILE, {})
    if not isinstance(raw, dict):
        raw = {}
    return str(raw.get("hostname") or raw.get("site_name") or socket.gethostname() or "fw01").strip()


def _load_cluster_state() -> dict:
    raw = read_json(CLUSTER_FILE, None)
    try:
        return clmod.normalize_state(raw if raw is not None else {}, hostname=_cluster_hostname())
    except clmod.ClusterError as exc:
        raise HelperError(f"cluster.json ungueltig: {exc}") from exc


def _load_cluster_runtime() -> dict:
    try:
        raw = read_json(CLUSTER_RUNTIME_FILE, {})
    except HelperError:
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    raw.setdefault("version", 1)
    return raw


def _save_cluster_runtime(data: dict) -> None:
    CLUSTER_RUNTIME_FILE.parent.mkdir(parents=True, exist_ok=True)
    write_file(
        CLUSTER_RUNTIME_FILE,
        json.dumps(data, indent=2, ensure_ascii=False) + "\n",
        0o600,
    )
    try:
        shutil.chown(CLUSTER_RUNTIME_FILE, "root", "root")
    except (OSError, LookupError):
        pass


def _cluster_runtime_update(values: dict) -> None:
    runtime = _load_cluster_runtime()
    runtime.update(values)
    _save_cluster_runtime(runtime)


def _cluster_vrrp_vips(interfaces_state: dict | None) -> set[str]:
    result: set[str] = set()
    if not isinstance(interfaces_state, dict):
        return result
    for entry in interfaces_state.get("vrrp") or []:
        if not isinstance(entry, dict):
            continue
        for vip in entry.get("vips") or []:
            try:
                result.add(str(ipaddress.ip_interface(str(vip)).ip))
            except ValueError:
                continue
    return result


def _local_ip_addresses() -> set[str]:
    proc = run(["ip", "-o", "addr", "show"], timeout=10)
    result: set[str] = set()
    for match in re.finditer(r"\binet6?\s+([0-9a-fA-F:.]+)/\d+", proc.stdout or ""):
        try:
            result.add(str(ipaddress.ip_address(match.group(1))))
        except ValueError:
            continue
    return result


def _cluster_local_master(
    state: dict | None = None,
    interfaces_state: dict | None = None,
) -> bool:
    st = state if state is not None else _load_cluster_state()
    if not st.get("enabled"):
        return False
    if interfaces_state is None:
        try:
            interfaces_state = _load_network_state()
        except HelperError:
            interfaces_state = None
    vips = _cluster_vrrp_vips(interfaces_state)
    if vips:
        return bool(vips & _local_ip_addresses())
    return str(st.get("role") or "primary") == "primary"


def _cluster_public_key() -> str:
    if CLUSTER_PUB.is_file():
        return CLUSTER_PUB.read_text(encoding="utf-8").strip()
    return ""


def _cluster_ensure_key(node_id: str) -> str:
    CLUSTER_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(CLUSTER_DIR, 0o700)
        shutil.chown(CLUSTER_DIR, "root", "root")
        if CLUSTER_KEY.is_file():
            os.chmod(CLUSTER_KEY, 0o600)
            shutil.chown(CLUSTER_KEY, "root", "root")
        if CLUSTER_PUB.is_file():
            os.chmod(CLUSTER_PUB, 0o644)
            shutil.chown(CLUSTER_PUB, "root", "root")
    except (OSError, LookupError):
        pass
    if not CLUSTER_KEY.is_file():
        proc = run(
            [
                "ssh-keygen",
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                f"scutarius-cluster-{node_id}",
                "-f",
                str(CLUSTER_KEY),
            ],
            timeout=30,
        )
        if proc.returncode != 0:
            raise HelperError(
                "Cluster-Schluessel konnte nicht erzeugt werden: "
                + (proc.stderr.strip() or proc.stdout.strip())[:300]
            )
        try:
            os.chmod(CLUSTER_KEY, 0o600)
            os.chmod(CLUSTER_PUB, 0o644)
            shutil.chown(CLUSTER_KEY, "root", "root")
            shutil.chown(CLUSTER_PUB, "root", "root")
        except (OSError, LookupError):
            pass
    return _cluster_public_key()


def _cluster_authorized_keys_sync(state: dict) -> None:
    try:
        pw = pwd.getpwnam(clmod.SYNC_USER)
    except KeyError:
        return
    home = Path(pw.pw_dir)
    ssh_dir = home / ".ssh"
    ssh_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(ssh_dir, 0o700)
        shutil.chown(ssh_dir, clmod.SYNC_USER, clmod.SYNC_USER)
    except (OSError, LookupError):
        pass
    auth = ssh_dir / "authorized_keys"
    existing = ""
    if auth.is_file():
        try:
            existing = auth.read_text(encoding="utf-8")
        except OSError:
            existing = ""
    lines: list[str] = []
    skip = False
    for line in existing.splitlines():
        if line.strip() == "# scutarius-cluster begin":
            skip = True
            continue
        if line.strip() == "# scutarius-cluster end":
            skip = False
            continue
        if not skip:
            lines.append(line)
    block = clmod.render_authorized_key(state, _cluster_public_key())
    content = "\n".join(lines).rstrip("\n")
    if block:
        content = (content + "\n" if content else "") + block.rstrip("\n")
    if content:
        content += "\n"
    tmp = auth.with_name(".authorized_keys.cluster.tmp")
    tmp.write_text(content, encoding="utf-8")
    os.chmod(tmp, 0o600)
    try:
        shutil.chown(tmp, clmod.SYNC_USER, clmod.SYNC_USER)
    except (OSError, LookupError):
        pass
    os.replace(tmp, auth)


def _cluster_sudoers_sync() -> None:
    path = Path("/etc/sudoers.d/81-scutarius-cluster")
    text = (
        "# scutarius cluster: restricted peer sync entry point (forced SSH command)\n"
        f"{clmod.SYNC_USER} ALL=(root) NOPASSWD: /usr/local/sbin/scutarius-root cluster-receive\n"
    )
    try:
        write_file(path, text, 0o440)
        run(["visudo", "-cf", str(path)], timeout=15)
    except Exception as exc:  # noqa: BLE001
        _log_net(f"CLUSTER sudoers sync failed: {exc}")


def _cluster_ssh_cmd(state: dict) -> list[str]:
    peer = clmod.effective_peer_ip(state)
    if not peer:
        raise HelperError("Peer-Adresse fehlt")
    if not CLUSTER_KEY.is_file():
        raise HelperError("Cluster-Schluessel fehlt")
    if not state.get("peer_host_key"):
        raise HelperError("Peer-Host-Key fehlt")
    if not CLUSTER_KNOWN_HOSTS.is_file():
        raise HelperError("known_hosts fuer Cluster fehlt")
    cmd = [
        "ssh",
        "-i",
        str(CLUSTER_KEY),
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={CLUSTER_KNOWN_HOSTS}",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "ConnectTimeout=8",
        "-o",
        "ServerAliveInterval=5",
        "-o",
        "ServerAliveCountMax=2",
        "-p",
        str(int(state.get("peer_port") or 22)),
    ]
    local = clmod.local_sync_ip(state)
    if local:
        cmd += ["-b", local]
    cmd += ["-l", clmod.SYNC_USER, peer, clmod.SYNC_FORCED_COMMAND]
    return cmd


def _cluster_ssh_envelope(state: dict, envelope: dict, timeout: int = 120) -> dict:
    cmd = _cluster_ssh_cmd(state)
    payload = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
    env = dict(os.environ, PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    try:
        proc = subprocess.run(
            cmd,
            input=payload,
            capture_output=True,
            timeout=timeout,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise HelperError(f"Peer-Timeout nach {timeout}s") from exc
    except OSError as exc:
        raise HelperError(f"Peer-SSH fehlgeschlagen: {exc}") from exc
    out = proc.stdout.decode("utf-8", "replace").strip()
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace").strip()
        raise HelperError(f"Peer-SSH rc={proc.returncode}: {(err or out)[-400:]}")
    try:
        data = json.loads(out)
    except ValueError:
        try:
            data = json.loads(out.splitlines()[-1])
        except (ValueError, IndexError) as exc:
            raise HelperError(f"Peer-Antwort ungueltig: {out[:300]}") from exc
    if not isinstance(data, dict):
        raise HelperError("Peer-Antwort ist kein JSON-Objekt")
    return data


def _cluster_units_apply(state: dict) -> None:
    units = clmod.render_sync_units(int(state.get("sync_interval_seconds") or 60))
    unit_dir = Path("/etc/systemd/system")
    unit_dir.mkdir(parents=True, exist_ok=True)
    for name, text in units.items():
        write_file(unit_dir / name, text, 0o644)
    run(["systemctl", "daemon-reload"], timeout=30)
    all_units = list(units)
    if state.get("enabled"):
        run(["systemctl", "enable", "scutarius-cluster-config-sync.timer"], timeout=30)
        run(["systemctl", "restart", "scutarius-cluster-config-sync.timer"], timeout=30)
        for prefix, enabled in (
            ("scutarius-cluster-lease-sync", bool(state.get("lease_sync"))),
            ("scutarius-cluster-fail2ban-sync", bool(state.get("fail2ban_sync"))),
        ):
            if enabled:
                run(["systemctl", "enable", "--now", f"{prefix}.timer"], timeout=30)
                run(["systemctl", "restart", f"{prefix}.timer"], timeout=30)
                run(["systemctl", "enable", "--now", f"{prefix}.path"], timeout=30)
            else:
                run(["systemctl", "disable", "--now", f"{prefix}.timer", f"{prefix}.path"], timeout=30)
    else:
        run(["systemctl", "disable", "--now"] + all_units, timeout=60)


def _cluster_conntrackd_apply(state: dict) -> None:
    binary = shutil.which("conntrackd")
    if not state.get("enabled") or not state.get("conntrackd"):
        if binary:
            run(["systemctl", "disable", "--now", CONNTRACKD_SERVICE], timeout=30)
        return
    peer_ip = clmod.effective_peer_ip(state)
    local_ip = clmod.local_sync_ip(state)
    if not peer_ip or not local_ip:
        raise HelperError("conntrackd: lokale Sync-IP und Peer-Sync-IP muessen gesetzt sein")
    if not binary:
        raise HelperError("conntrackd ist nicht installiert")
    text = clmod.render_conntrackd_conf(state)
    CONNTRACKD_CONF.parent.mkdir(parents=True, exist_ok=True)
    old_text = CONNTRACKD_CONF.read_text(encoding="utf-8") if CONNTRACKD_CONF.is_file() else None
    write_file(CONNTRACKD_CONF, text, 0o644)
    run(["systemctl", "enable", CONNTRACKD_SERVICE], timeout=30)
    proc = run(["systemctl", "restart", CONNTRACKD_SERVICE], timeout=60)
    if proc.returncode != 0 or not _wait_unit(CONNTRACKD_SERVICE, 15):
        detail = proc.stderr.strip() or proc.stdout.strip()
        try:
            journal = run(
                ["journalctl", "-u", CONNTRACKD_SERVICE, "-n", "10", "--no-pager", "-o", "cat"],
                timeout=15,
            ).stdout.strip()
            detail = detail or journal
        except Exception:  # noqa: BLE001
            pass
        if old_text is not None:
            try:
                write_file(CONNTRACKD_CONF, old_text, 0o644)
                run(["systemctl", "restart", CONNTRACKD_SERVICE], timeout=60)
            except Exception:  # noqa: BLE001
                pass
        raise HelperError("conntrackd startet nicht: " + detail[-500:])


def _cluster_service_state_apply(service: str, active: bool, master: bool) -> None:
    if active and master:
        run(["systemctl", "enable", service], timeout=30)
        run(["systemctl", "restart", service], timeout=60)
        _wait_unit(service, 20)
    else:
        run(["systemctl", "disable", "--now", service], timeout=60)


def _cluster_services_sync(
    interfaces_state: dict | None = None,
    master: bool | None = None,
) -> dict:
    try:
        state = _load_cluster_state()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    if not state.get("enabled"):
        return {"ok": True, "skipped": True}
    if interfaces_state is None:
        try:
            interfaces_state = _load_network_state()
        except HelperError as exc:
            return {"ok": False, "error": str(exc)}
    if not interfaces_state:
        return {"ok": True, "skipped": True}
    if master is None:
        master = _cluster_local_master(state, interfaces_state)
    try:
        dns_text, dns_active = ifaces.render_dnsmasq(
            interfaces_state, include_vpn=_dnsmasq_include_vpn()
        )
        _dnsmasq_test(dns_text)
        radvd_text, radvd_count = ifaces.render_radvd(interfaces_state)
        if radvd_count:
            _radvd_test(radvd_text)
        kea_text, kea_count = ifaces.render_kea_dhcp6(interfaces_state)
        if kea_count:
            _kea_test(kea_text)
        ndppd_text, ndppd_count = ifaces.render_ndppd(interfaces_state)
        if ndppd_count:
            _ndppd_test(ndppd_text)
    except (ifaces.InterfaceError, HelperError) as exc:
        return {"ok": False, "error": str(exc)}
    DNSMASQ_CONF.parent.mkdir(parents=True, exist_ok=True)
    write_file(DNSMASQ_CONF, dns_text, 0o644)
    _cluster_service_state_apply("dnsmasq", bool(dns_active), master)
    if radvd_count:
        write_file(RADVD_CONF, radvd_text, 0o644)
        _cluster_service_state_apply("radvd", True, master)
    else:
        run(["systemctl", "disable", "--now", "radvd"], timeout=60)
        RADVD_CONF.unlink(missing_ok=True)
    if kea_count:
        KEA_CONF.parent.mkdir(parents=True, exist_ok=True)
        write_file(KEA_CONF, kea_text, 0o644)
        _cluster_service_state_apply("kea-dhcp6-server", True, master)
    else:
        run(["systemctl", "disable", "--now", "kea-dhcp6-server"], timeout=60)
        KEA_CONF.unlink(missing_ok=True)
    if ndppd_count:
        write_file(NDPPD_CONF, ndppd_text, 0o644)
        _cluster_service_state_apply(NDPPD_UNIT_NAME, True, master)
    else:
        run(["systemctl", "disable", "--now", NDPPD_UNIT_NAME], timeout=60)
        NDPPD_CONF.unlink(missing_ok=True)
    return {"ok": True, "master": master}


def _cluster_apply_network_shared() -> None:
    state = _load_network_state()
    if not state:
        return
    result = _cluster_services_sync(state)
    if not result.get("ok"):
        raise HelperError(str(result.get("error") or "Netzwerk-Shared-Apply fehlgeschlagen"))


def _cluster_collect_shared_files() -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for name in clmod.SHARED_STATE_FILES:
        path = STATE / name
        if path.is_file():
            files[f"state/{name}"] = path.read_bytes()
    secret = STATE / "secret.key"
    if secret.is_file():
        files["state/secret.key"] = secret.read_bytes()
    for archive, (source, _mode, _owner, _group, _sensitive) in cfgmod.TLS_FILES.items():
        path = Path(source)
        if path.is_file():
            files[archive] = path.read_bytes()
    if CERT_STORE.is_dir():
        for entry in sorted(CERT_STORE.iterdir()):
            if not entry.is_dir() or not cfgmod.CERT_ID_RE.fullmatch(entry.name):
                continue
            for filename in sorted(cfgmod.CERT_FILES):
                path = entry / filename
                if path.is_file():
                    files[f"certificates/{entry.name}/{filename}"] = path.read_bytes()
    if PKI_CA_DIR.is_dir():
        for filename in ("ca.crt", "ca.key", "ca.crl", "index.txt", "serial", "ca.cnf"):
            path = PKI_CA_DIR / filename
            if path.is_file():
                files[f"pki/ca/{filename}"] = path.read_bytes()
    if PKI_ISSUED_DIR.is_dir():
        for entry in sorted(PKI_ISSUED_DIR.iterdir()):
            if not entry.is_dir() or not re.fullmatch(r"[a-f0-9]{12}", entry.name):
                continue
            for filename in ("cert.pem", "key.pem", "req.csr"):
                path = entry / filename
                if path.is_file():
                    files[f"pki/issued/{entry.name}/{filename}"] = path.read_bytes()
    try:
        acme_state = _load_acme_state()
        acme_domain = acmemod.primary_domain(acme_state)
    except Exception:  # noqa: BLE001
        acme_domain = ""
    if acme_domain:
        live_dir = Path(acmemod.live_dir(acme_domain))
        for filename in ("fullchain.pem", "privkey.pem", "cert.pem", "chain.pem"):
            path = live_dir / filename
            if path.is_file():
                files[f"acme/live/{acme_domain}/{filename}"] = path.read_bytes()
    config_raw = read_json(CONFIG_FILE, {})
    if not isinstance(config_raw, dict):
        config_raw = {}
    files["shared/config.json"] = (
        json.dumps(clmod.extract_shared_config(config_raw), indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    interfaces_raw = read_json(INTERFACES_FILE, {})
    if not isinstance(interfaces_raw, dict):
        interfaces_raw = {}
    files["shared/interfaces.json"] = (
        json.dumps(clmod.extract_shared_interfaces(interfaces_raw), indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    return files


def _cluster_write_owned(path: Path, data: bytes, mode: int, owner: str, group: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.cluster.tmp")
    tmp.write_bytes(data)
    os.chmod(tmp, mode)
    try:
        shutil.chown(tmp, owner, group)
    except (OSError, LookupError):
        try:
            shutil.chown(tmp, "root", "root")
        except (OSError, LookupError):
            pass
    os.replace(tmp, path)


def _cluster_target_for_archive(path: str) -> tuple[Path, int, str, str] | None:
    if path in ("shared/config.json", "shared/interfaces.json"):
        return None
    if path.startswith("state/"):
        name = path[len("state/"):]
        if name in clmod.SHARED_STATE_FILES or name == "secret.key":
            return STATE / name, 0o600, "scutarius", "scutarius"
        return None
    if path in cfgmod.TLS_FILES:
        source, mode, owner, group, _sensitive = cfgmod.TLS_FILES[path]
        return Path(source), int(mode), owner, group
    if path.startswith("certificates/"):
        bits = path[len("certificates/"):].split("/")
        if len(bits) == 2:
            return CERT_STORE / bits[0] / bits[1], 0o600, "root", "root"
        return None
    if path.startswith("pki/ca/"):
        return PKI_CA_DIR / path[len("pki/ca/"):], 0o600, "root", "root"
    if path.startswith("pki/issued/"):
        bits = path[len("pki/issued/"):].split("/")
        if len(bits) == 2:
            return PKI_ISSUED_DIR / bits[0] / bits[1], 0o600, "root", "root"
        return None
    if path.startswith("acme/live/"):
        bits = path[len("acme/live/"):].split("/")
        if len(bits) == 2:
            mode = 0o600 if bits[1] == "privkey.pem" else 0o644
            return Path(acmemod.live_dir(bits[0])) / bits[1], mode, "root", "root"
        return None
    return None


def _cluster_apply_changed(changed: set[str]) -> list[str]:
    applied: list[str] = []
    if "shared/interfaces.json" in changed:
        _cluster_apply_network_shared()
        applied.append("network-shared")

    def run_step(name: str, func) -> None:
        try:
            result = func()
        except Exception as exc:  # noqa: BLE001
            raise HelperError(f"{name}: {exc}") from exc
        if isinstance(result, dict) and result.get("ok") is False:
            raise HelperError(f"{name}: {result.get('error') or 'unbekannter Fehler'}")
        applied.append(name)

    pki_changed = bool(
        "pki.json" in changed
        or any(path.startswith(("pki/", "certificates/")) for path in changed)
    )
    if "scripts.json" in changed:
        run_step("scripts", scripts_apply)
    if "dns-filter.json" in changed:
        run_step("dns-filter", dns_filter_apply)
    if "monitoring.json" in changed:
        run_step("monitoring", lambda: monitoring_apply("{}"))
    if "multiwan.json" in changed:
        run_step("multiwan", multiwan_apply)
    if "pbr.json" in changed:
        run_step("pbr", pbr_apply)
    if "ntp.json" in changed:
        run_step("ntp", ntp_apply)
    if "routing.json" in changed:
        run_step("routing", routing_apply)
    if "qos.json" in changed:
        run_step("qos", qos_apply)
    if "wireguard.json" in changed:
        run_step("wireguard", apply_wireguard)
    if "ipsec.json" in changed or "ipsec-profiles.json" in changed:
        run_step("ipsec-psk", apply_psk)
        run_step("ipsec-reload", ipsec_reload)
    if (
        pki_changed
        or any(
            path.startswith("state/openconnect")
            or path.startswith("state/ocserv")
            for path in changed
        )
    ):
        run_step("ocserv", ocserv_apply)
    if pki_changed or any(path.startswith("state/openvpn") for path in changed):
        run_step("openvpn", openvpn_apply)
    if pki_changed or "ipsec.json" in changed:
        run_step("ipsec-s2s", ipsec_s2s_apply)
    if "acme.json" in changed or any(path.startswith("acme/") for path in changed):
        run_step(
            "acme-deploy",
            lambda: acme_deploy()
            if _acme_live_domain(_load_acme_state())
            else {"ok": True, "skipped": True},
        )
    if "suricata.json" in changed:
        run_step("suricata", suricata_apply)
    firewall_changed = bool(
        changed
        & {
            "filter-rules.json",
            "filter-chains.json",
            "nat-rules.json",
            "address-lists.json",
            "blocklists.json",
            "geoip.json",
            "monitoring.json",
            "shared/interfaces.json",
            "interfaces.json",
        }
    )
    if firewall_changed:
        run_step("firewall", apply_firewall)
    if "ssh.json" in changed:
        run_step("ssh", ssh_apply)
    if "netwatch.json" in changed:
        run_step("netwatch", netwatch_apply)
    if "ddns.json" in changed:
        run_step("ddns", ddns_apply)
    if "kernel-routes.json" in changed:
        run_step("kernel-routes", kernel_routes_apply)
    if "backup-schedule.json" in changed:
        run_step("backup-schedule", lambda: config_backup_apply("{}"))
    return applied


def _cluster_schedule_gui_restart() -> None:
    unit = f"scutarius-cluster-gui-{secrets.token_hex(4)}"
    run(
        [
            "systemd-run",
            "--unit",
            unit,
            "--collect",
            "--on-active=2",
            "/bin/systemctl",
            "restart",
            "scutarius",
        ],
        timeout=15,
    )


def _cluster_history_items() -> list[dict]:
    if not CLUSTER_HISTORY_DIR.is_dir():
        return []
    items: list[dict] = []
    for path in sorted(CLUSTER_HISTORY_DIR.glob(f"{clmod.ARCHIVE_PREFIX}*.tar.gz")):
        if not path.is_file():
            continue
        try:
            st = path.stat()
        except OSError:
            continue
        items.append(
            {
                "id": path.name,
                "size": st.st_size,
                "mtime": int(st.st_mtime),
            }
        )
    items.sort(key=lambda item: (item["mtime"], item["id"]), reverse=True)
    return items


def _cluster_prune_history(keep: int) -> None:
    items = _cluster_history_items()
    for item in items[max(1, int(keep)):]:
        try:
            (CLUSTER_HISTORY_DIR / item["id"]).unlink(missing_ok=True)
        except OSError:
            pass


def _cluster_save_history(data: bytes, config_hash: str) -> str:
    CLUSTER_HISTORY_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(CLUSTER_HISTORY_DIR, 0o700)
        shutil.chown(CLUSTER_HISTORY_DIR, "root", "root")
    except (OSError, LookupError):
        pass
    name = (
        f"{clmod.ARCHIVE_PREFIX}{time.strftime('%Y%m%d-%H%M%S')}-"
        f"{secrets.token_hex(4)}.tar.gz"
    )
    target = CLUSTER_HISTORY_DIR / name
    tmp = CLUSTER_HISTORY_DIR / f".{name}.tmp"
    tmp.write_bytes(data)
    os.chmod(tmp, 0o600)
    os.replace(tmp, target)
    return name


def _cluster_local_summary(
    state: dict | None = None,
    interfaces_state: dict | None = None,
    runtime: dict | None = None,
) -> dict:
    st = state if state is not None else _load_cluster_state()
    if interfaces_state is None:
        try:
            interfaces_state = _load_network_state()
        except HelperError:
            interfaces_state = None
    rt = runtime if runtime is not None else _load_cluster_runtime()
    vips = _cluster_vrrp_vips(interfaces_state)
    present = sorted(vips & _local_ip_addresses())
    master = _cluster_local_master(st, interfaces_state)
    received = rt.get("last_sync_received") if isinstance(rt.get("last_sync_received"), dict) else {}
    try:
        update_st = read_json(updatermod.STATUS_FILE, {})
    except HelperError:
        update_st = {}
    if not isinstance(update_st, dict):
        update_st = {}
    return {
        "ok": True,
        "update_state": str(update_st.get("state") or ""),
        "update_running": update_st.get("state") == "running",
        "update_target": str(update_st.get("target_version") or ""),
        "update_error": str(update_st.get("error") or "")[:200],
        "node_id": st.get("node_id", ""),
        "hostname": _cluster_hostname(),
        "role": st.get("role", "primary"),
        "master": master,
        "vrrp_vips": sorted(vips),
        "vrrp_vips_present": present,
        "vrrp_priorities": {
            str(entry.get("name") or ""): int(entry.get("priority") or 0)
            for entry in (interfaces_state or {}).get("vrrp") or []
            if isinstance(entry, dict) and entry.get("name")
        },
        "keepalived": service_state("keepalived"),
        "conntrackd": service_state(CONNTRACKD_SERVICE),
        "product_version": appconfig.PRODUCT_VERSION,
        "schema_version": _bak_schema_version(),
        "config_hash": str(received.get("hash") or ""),
        "last_sync_received": received,
        "last_lease_received": rt.get("last_lease_received") or {},
        "last_fail2ban_sync": rt.get("last_fail2ban_sync") or {},
    }


def _cluster_apply_archive(
    data: bytes,
    *,
    local_state: dict,
    source: str = "peer",
    save_history: bool = True,
) -> dict:
    validated = clmod.validate_archive(data, migmod.CURRENT_SCHEMA)
    manifest = validated["manifest"]
    files = validated["files"]
    config_hash = validated["config_hash"]
    if (
        _cluster_local_master(local_state)
        and str(manifest.get("node_id") or "") != str(local_state.get("node_id") or "")
    ):
        raise HelperError("Split-Brain-Schutz: Empfaenger ist Master")
    warnings: list[str] = []
    if int(manifest.get("schema_version") or 0) != _bak_schema_version():
        warnings.append(
            "Schema-Version des Masters weicht ab "
            f"({manifest.get('schema_version')} != {_bak_schema_version()})"
        )
    if str(manifest.get("product_version") or "") != appconfig.PRODUCT_VERSION:
        warnings.append(
            "Scutarius-Version des Masters weicht ab "
            f"({manifest.get('product_version')} != {appconfig.PRODUCT_VERSION})"
        )
    archive_files = {path: payload for path, payload in files.items() if path != clmod.MANIFEST_NAME}
    target_specs: list[tuple[str, Path, int, str, str]] = []
    for path, payload in archive_files.items():
        spec = _cluster_target_for_archive(path)
        if spec is None:
            continue
        target, mode, owner, group = spec
        target_specs.append((path, target, mode, owner, group))
    snap_paths = [item[1] for item in target_specs] + [CONFIG_FILE, INTERFACES_FILE, APPLIED_FILE]
    snap = _snapshot_paths(sorted(set(snap_paths)))
    changed: set[str] = set()
    try:
        for path, target, mode, owner, group in target_specs:
            current = target.read_bytes() if target.is_file() else None
            if current != archive_files[path]:
                _cluster_write_owned(target, archive_files[path], mode, owner, group)
                changed.add(path[len("state/"):] if path.startswith("state/") else path)
        if "shared/config.json" in archive_files:
            shared_cfg = json.loads(archive_files["shared/config.json"].decode("utf-8"))
            local_cfg = read_json(CONFIG_FILE, {})
            if not isinstance(local_cfg, dict):
                local_cfg = {}
            merged_cfg = clmod.merge_shared_config(local_cfg, shared_cfg)
            if merged_cfg != local_cfg:
                write_file(CONFIG_FILE, json.dumps(merged_cfg, indent=2, ensure_ascii=False) + "\n", 0o600)
                _chown_scutarius(CONFIG_FILE)
                changed.add("shared/config.json")
        if "shared/interfaces.json" in archive_files:
            shared_if = json.loads(archive_files["shared/interfaces.json"].decode("utf-8"))
            local_if = read_json(INTERFACES_FILE, {})
            if not isinstance(local_if, dict):
                local_if = {}
            merged_if = clmod.merge_shared_interfaces(local_if, shared_if)
            try:
                inv = ifaces.inventory()
            except Exception:  # noqa: BLE001
                inv = None
            try:
                normalized_if = ifaces.normalize_state(merged_if, inv)
            except ifaces.InterfaceError as exc:
                raise HelperError(f"Interfaces-Shared ungueltig: {exc}") from exc
            if normalized_if != local_if:
                _write_network_state(normalized_if)
                _write_applied(normalized_if)
                changed.add("shared/interfaces.json")
        applied = _cluster_apply_changed(changed)
        if local_state.get("enabled") and "network-shared" not in applied:
            services = _cluster_services_sync()
            if not services.get("ok"):
                raise HelperError(
                    "Cluster-Dienste: " + str(services.get("error") or "unbekannter Fehler")
                )
            applied.append("cluster-services")
        if changed & {"shared/config.json", "secret.key"} or any(
            path.startswith(("tls/", "pki/", "certificates/", "acme/")) for path in changed
        ):
            _cluster_schedule_gui_restart()
    except Exception as exc:  # noqa: BLE001
        try:
            _restore_paths(snap)
        except Exception as rollback_exc:  # noqa: BLE001
            _log_net(f"CLUSTER rollback restore failed: {rollback_exc}")
        try:
            _bak_apply_chain()
        except Exception as rollback_exc:  # noqa: BLE001
            _log_net(f"CLUSTER rollback apply failed: {rollback_exc}")
        raise HelperError(f"Shared-Apply fehlgeschlagen: {exc}") from exc
    history_id = ""
    if save_history:
        try:
            history_id = _cluster_save_history(data, config_hash)
            _cluster_prune_history(int(local_state.get("history_keep") or 5))
        except OSError as exc:
            warnings.append(f"Sync-Historie nicht speicherbar: {exc}")
    return {
        "ok": True,
        "source": source,
        "node_id": manifest.get("node_id", ""),
        "hostname": manifest.get("hostname", ""),
        "config_hash": config_hash,
        "product_version": manifest.get("product_version", ""),
        "schema_version": manifest.get("schema_version", 0),
        "changed": sorted(changed),
        "applied": applied,
        "history_id": history_id,
        "warnings": warnings,
    }


def cluster_apply(payload: str = "{}") -> dict:
    try:
        params = _parse_json_payload(payload or "{}")
        hostname = _cluster_hostname()
        state = clmod.normalize_state(params, hostname=hostname)
        interfaces_state = None
        try:
            interfaces_state = _load_network_state()
        except HelperError:
            interfaces_state = None
        errors = clmod.preflight_errors(
            state,
            interfaces_state,
            read_json(CONFIG_FILE, {}),
            _bak_schema_version(),
        )
        if state["enabled"] and errors:
            return {"ok": False, "error": "Cluster-Preflight: " + "; ".join(errors)}
        old = _load_cluster_state()
        public_key = _cluster_ensure_key(state["node_id"])
        write_file(
            CLUSTER_FILE,
            json.dumps(state, indent=2, ensure_ascii=False) + "\n",
            0o600,
        )
        _chown_scutarius(CLUSTER_FILE)
        known_hosts = clmod.render_known_hosts(state)
        if known_hosts:
            write_file(CLUSTER_KNOWN_HOSTS, known_hosts, 0o600)
        else:
            CLUSTER_KNOWN_HOSTS.unlink(missing_ok=True)
        _cluster_authorized_keys_sync(state)
        _cluster_sudoers_sync()
        _cluster_conntrackd_apply(state)
        _cluster_units_apply(state)
        Path("/run/scutarius").mkdir(parents=True, exist_ok=True)
        if not state["enabled"]:
            for flag in Path("/run/scutarius").glob("vrrp-force-backup-*"):
                flag.unlink(missing_ok=True)
        if (
            old.get("enabled") != state.get("enabled")
            or old.get("sync_interface") != state.get("sync_interface")
            or old.get("peer_host") != state.get("peer_host")
            or old.get("sync_peer_ip") != state.get("sync_peer_ip")
            or old.get("conntrackd") != state.get("conntrackd")
            or old.get("conntrackd_port") != state.get("conntrackd_port")
        ):
            fw = apply_firewall()
            if not fw.get("ok"):
                return {"ok": False, "error": "Firewall (Cluster): " + str(fw.get("error") or "")}
        if state["enabled"]:
            services = _cluster_services_sync(interfaces_state)
            if not services.get("ok"):
                return {
                    "ok": False,
                    "error": "Cluster-Dienste: " + str(services.get("error") or ""),
                }
        if old.get("enabled") != state.get("enabled") or old.get("peer_host") != state.get("peer_host"):
            _cluster_schedule_gui_restart()
        return {
            "ok": True,
            "config": state,
            "local_public_key": public_key,
            "preflight_errors": errors,
        }
    except (HelperError, clmod.ClusterError) as exc:
        return {"ok": False, "error": str(exc)}


def cluster_scan_hostkey(payload: str = "{}") -> dict:
    try:
        params = _parse_json_payload(payload or "{}")
        state = _load_cluster_state()
        host = str(params.get("peer_host") or state.get("peer_host") or "").strip()
        try:
            host = diagnostics_clean_host(host)
        except Exception as exc:  # noqa: BLE001
            raise HelperError(str(exc)) from exc
        port = int(params.get("peer_port") or state.get("peer_port") or 22)
        if not host:
            raise HelperError("Peer-Host fehlt")
        proc = run(
            ["ssh-keyscan", "-T", "5", "-p", str(port), "-t", "ed25519", host],
            timeout=20,
        )
        line = ""
        for candidate in (proc.stdout or "").splitlines():
            candidate = candidate.strip()
            if not candidate or candidate.startswith("#"):
                continue
            try:
                line = clmod.validate_host_key(candidate)
                break
            except clmod.ClusterError:
                continue
        if not line:
            raise HelperError(
                "Kein SSH-Host-Key gefunden: "
                + (proc.stderr.strip() or proc.stdout.strip())[:300]
            )
        state["peer_host_key"] = line
        write_file(CLUSTER_FILE, json.dumps(state, indent=2, ensure_ascii=False) + "\n", 0o600)
        _chown_scutarius(CLUSTER_FILE)
        write_file(CLUSTER_KNOWN_HOSTS, clmod.render_known_hosts(state), 0o600)
        return {"ok": True, "peer_host_key": line}
    except (HelperError, clmod.ClusterError, ValueError) as exc:
        return {"ok": False, "error": str(exc)}


def diagnostics_clean_host(value: str) -> str:
    return diagmod.clean_host(value, "Peer-Host").lower()


def cluster_role() -> dict:
    try:
        state = _load_cluster_state()
    except HelperError:
        return {"ok": False, "enabled": False, "master": True}
    if not state.get("enabled"):
        return {"ok": True, "enabled": False, "master": True}
    try:
        master = _cluster_local_master(state)
    except HelperError:
        master = False
    return {"ok": True, "enabled": True, "master": master}


def cluster_status() -> dict:
    config_error = ""
    try:
        state = _load_cluster_state()
    except HelperError as exc:
        state = clmod.default_state(_cluster_hostname())
        config_error = str(exc)
    interfaces_state = None
    try:
        interfaces_state = _load_network_state()
    except HelperError:
        interfaces_state = None
    runtime = _load_cluster_runtime()
    summary = _cluster_local_summary(state, interfaces_state, runtime)
    errors = (
        clmod.preflight_errors(
            state, interfaces_state, read_json(CONFIG_FILE, {}), _bak_schema_version()
        )
        if state.get("enabled")
        else []
    )
    warnings: list[str] = []
    if config_error:
        warnings.append(config_error)
    if state.get("enabled") and not _cluster_vrrp_vips(interfaces_state):
        warnings.append("Keine VRRP-Instanz konfiguriert; Master-Erkennung nutzt die konfigurierte Rolle")
    if (
        state.get("enabled")
        and _cluster_vrrp_vips(interfaces_state)
        and summary["keepalived"] != "active"
    ):
        warnings.append("keepalived ist nicht aktiv (VRRP-Instanzen konfiguriert)")
    peer_status: dict = {}
    peer_error = ""
    if (
        state.get("enabled")
        and clmod.effective_peer_ip(state)
        and state.get("peer_host_key")
        and state.get("peer_public_key")
    ):
        try:
            peer_status = _cluster_ssh_envelope(state, {"action": "status"}, timeout=10)
        except HelperError as exc:
            peer_error = str(exc)
    if peer_status:
        if summary["master"] and peer_status.get("master"):
            warnings.append("Split-Brain: beide Nodes melden sich als Master")
        if not summary["master"] and not peer_status.get("master"):
            warnings.append("Kein Master erkannt (beide Nodes Standby)")
        if peer_status.get("schema_version") != _bak_schema_version():
            warnings.append("Schema-Version weicht vom Peer ab")
        if peer_status.get("product_version") != appconfig.PRODUCT_VERSION:
            warnings.append("Scutarius-Version weicht vom Peer ab")
        if summary["master"]:
            sent = runtime.get("last_sync_sent") if isinstance(runtime.get("last_sync_sent"), dict) else {}
            sent_hash = str(sent.get("hash") or "")
            peer_hash = str(peer_status.get("config_hash") or "")
            if sent_hash and peer_hash and sent_hash != peer_hash:
                warnings.append("Peer hat einen anderen Konfigurationsstand (Sync ausstehend)")
    elif state.get("enabled") and peer_error:
        warnings.append("Peer nicht erreichbar: " + peer_error[:200])
    return {
        "ok": True,
        "config": state,
        "config_error": config_error,
        "local_public_key": _cluster_public_key(),
        "master": summary["master"],
        "node_id": summary["node_id"],
        "hostname": summary["hostname"],
        "role": summary["role"],
        "vrrp_vips": summary["vrrp_vips"],
        "vrrp_vips_present": summary["vrrp_vips_present"],
        "keepalived": summary["keepalived"],
        "conntrackd": summary["conntrackd"],
        "preflight_errors": errors,
        "warnings": warnings,
        "peer": peer_status,
        "peer_error": peer_error,
        "runtime": {
            "last_sync_sent": runtime.get("last_sync_sent") or {},
            "last_sync_received": runtime.get("last_sync_received") or {},
            "last_lease_sync": runtime.get("last_lease_sync") or {},
            "last_lease_received": runtime.get("last_lease_received") or {},
            "last_fail2ban_sync": runtime.get("last_fail2ban_sync") or {},
        },
        "history": _cluster_history_items(),
        "product_version": appconfig.PRODUCT_VERSION,
        "schema_version": _bak_schema_version(),
    }


def cluster_sync(payload: str = "{}") -> dict:
    try:
        params = _parse_json_payload(payload or "{}")
        force = bool(params.get("force"))
        state = _load_cluster_state()
        if not state.get("enabled"):
            return {"ok": True, "skipped": True, "reason": "Cluster deaktiviert"}
        if not _cluster_local_master(state):
            return {"ok": True, "skipped": True, "reason": "Node ist nicht Master"}
        files = _cluster_collect_shared_files()
        archive = clmod.build_archive(
            files,
            node_id=state["node_id"],
            hostname=_cluster_hostname(),
            schema_version=_bak_schema_version(),
            product_version=appconfig.PRODUCT_VERSION,
        )
        config_hash = clmod.compute_config_hash(files)
        runtime = _load_cluster_runtime()
        sent = runtime.get("last_sync_sent") if isinstance(runtime.get("last_sync_sent"), dict) else {}
        if not force and sent.get("ok") and sent.get("hash") == config_hash:
            return {
                "ok": True,
                "skipped": True,
                "reason": "unveraendert",
                "config_hash": config_hash,
            }
        now = int(time.time())
        try:
            response = _cluster_ssh_envelope(
                state,
                {
                    "action": "config-sync",
                    "node_id": state["node_id"],
                    "archive": base64.b64encode(archive).decode("ascii"),
                    "config_hash": config_hash,
                },
                timeout=240,
            )
            if not response.get("ok"):
                raise HelperError(str(response.get("error") or "Peer hat Sync abgelehnt"))
            _cluster_runtime_update(
                {
                    "last_sync_sent": {
                        "at": now,
                        "hash": config_hash,
                        "ok": True,
                        "error": "",
                        "peer_node_id": response.get("receiver_node_id")
                        or response.get("node_id", ""),
                        "files": len(files),
                        "warnings": response.get("warnings") or [],
                    }
                }
            )
            _log_net(f"CLUSTER sync ok hash={config_hash[:12]} files={len(files)}")
            return {
                "ok": True,
                "config_hash": config_hash,
                "files": len(files),
                "peer": response,
            }
        except HelperError as exc:
            _cluster_runtime_update(
                {
                    "last_sync_sent": {
                        "at": now,
                        "hash": config_hash,
                        "ok": False,
                        "error": str(exc)[:400],
                        "files": len(files),
                    }
                }
            )
            _log_net(f"CLUSTER sync failed: {exc}")
            return {"ok": False, "error": str(exc), "config_hash": config_hash}
    except (HelperError, clmod.ClusterError, OSError) as exc:
        return {"ok": False, "error": str(exc)}


def cluster_rollback(payload: str = "{}") -> dict:
    try:
        params = _parse_json_payload(payload or "{}")
        ident = str(params.get("id") or "").strip()
        if not re.fullmatch(r"scutarius-cluster-\d{8}-\d{6}-[a-f0-9]{8}\.tar\.gz", ident):
            raise HelperError("Ungueltige Sync-Historie-ID")
        path = CLUSTER_HISTORY_DIR / ident
        if not path.is_file():
            raise HelperError("Sync-Stand nicht gefunden")
        state = _load_cluster_state()
        if not state.get("enabled"):
            raise HelperError("Cluster deaktiviert")
        data = path.read_bytes()
        result = _cluster_apply_archive(
            data,
            local_state=state,
            source="rollback",
            save_history=False,
        )
        _cluster_runtime_update(
            {
                "last_sync_received": {
                    "at": int(time.time()),
                    "hash": result["config_hash"],
                    "node_id": result.get("node_id", ""),
                    "ok": True,
                    "error": "",
                    "source": "rollback",
                }
            }
        )
        return result
    except (HelperError, clmod.ClusterError, OSError) as exc:
        return {"ok": False, "error": str(exc)}


def _cluster_lease_paths() -> dict[str, Path]:
    return {key: Path(path) for key, path in clmod.LEASE_FILES.items()}


def _cluster_lease_files_current() -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for key, path in _cluster_lease_paths().items():
        if path.is_file():
            try:
                files[key] = path.read_bytes()
            except OSError:
                continue
    return files


def _cluster_write_lease_file(key: str, data: bytes) -> None:
    path = _cluster_lease_paths()[key]
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        st = path.stat()
        mode = st.st_mode & 0o777
        uid, gid = st.st_uid, st.st_gid
    else:
        mode = 0o644 if key == "dnsmasq" else 0o640
        uid = gid = 0
        if key == "kea":
            try:
                pw = pwd.getpwnam("_kea")
                uid = gid = pw.pw_uid
            except KeyError:
                pass
    tmp = path.with_name(f".{path.name}.cluster.tmp")
    tmp.write_bytes(data)
    os.chmod(tmp, mode)
    try:
        os.chown(tmp, uid, gid)
    except OSError:
        pass
    os.replace(tmp, path)


def _cluster_lease_sync(payload: str = "{}", force: bool = False) -> dict:
    try:
        params = _parse_json_payload(payload or "{}") if payload else {}
        force = force or bool(params.get("force"))
        state = _load_cluster_state()
        if not state.get("enabled") or not state.get("lease_sync"):
            return {"ok": True, "skipped": True, "reason": "Lease-Sync deaktiviert"}
        if not _cluster_local_master(state):
            return {"ok": True, "skipped": True, "reason": "Node ist nicht Master"}
        files = _cluster_lease_files_current()
        encoded = clmod.encode_lease_files(files)
        hash_digest = hashlib.sha256(
            json.dumps(encoded, sort_keys=True).encode("utf-8")
        ).hexdigest()
        runtime = _load_cluster_runtime()
        sent = runtime.get("last_lease_sync") if isinstance(runtime.get("last_lease_sync"), dict) else {}
        if not force and sent.get("ok") and sent.get("hash") == hash_digest:
            return {"ok": True, "skipped": True, "reason": "unveraendert", "hash": hash_digest}
        now = int(time.time())
        try:
            response = _cluster_ssh_envelope(
                state,
                {
                    "action": "lease-sync",
                    "node_id": state["node_id"],
                    "files": encoded,
                    "hash": hash_digest,
                },
                timeout=30,
            )
            if not response.get("ok"):
                raise HelperError(str(response.get("error") or "Peer hat Lease-Sync abgelehnt"))
            _cluster_runtime_update(
                {
                    "last_lease_sync": {
                        "at": now,
                        "hash": hash_digest,
                        "ok": True,
                        "error": "",
                        "files": sorted(files),
                    }
                }
            )
            return {"ok": True, "hash": hash_digest, "files": sorted(files)}
        except HelperError as exc:
            _cluster_runtime_update(
                {
                    "last_lease_sync": {
                        "at": now,
                        "hash": hash_digest,
                        "ok": False,
                        "error": str(exc)[:400],
                        "files": sorted(files),
                    }
                }
            )
            _log_net(f"CLUSTER lease-sync failed: {exc}")
            return {"ok": False, "error": str(exc)}
    except (HelperError, clmod.ClusterError, OSError) as exc:
        return {"ok": False, "error": str(exc)}


def cluster_lease_sync(payload: str = "{}") -> dict:
    return _cluster_lease_sync(payload)


def _cluster_lease_receive(envelope: dict) -> dict:
    state = _load_cluster_state()
    if not state.get("enabled"):
        return {"ok": False, "error": "Cluster deaktiviert"}
    sender = str(envelope.get("node_id") or "")
    if _cluster_local_master(state) and sender != str(state.get("node_id") or ""):
        return {"ok": False, "error": "Split-Brain-Schutz: Empfaenger ist Master"}
    files = clmod.decode_lease_files(envelope.get("files"))
    for key, data in files.items():
        _cluster_write_lease_file(key, data)
    now = int(time.time())
    _cluster_runtime_update(
        {
            "last_lease_received": {
                "at": now,
                "ok": True,
                "files": sorted(files),
                "node_id": sender,
                "hash": str(envelope.get("hash") or ""),
            }
        }
    )
    return {"ok": True, "node_id": state.get("node_id", ""), "files": sorted(files)}


def _fail2ban_jails() -> list[str]:
    proc = run(["fail2ban-client", "status"], timeout=15)
    for line in (proc.stdout or "").splitlines():
        if "Jail list:" in line:
            raw = line.split(":", 1)[1]
            return sorted(
                part.strip()
                for part in raw.split(",")
                if part.strip() and clmod.JAIL_RE.fullmatch(part.strip())
            )
    return []


def _fail2ban_active_bans() -> dict[str, set[str]]:
    result: dict[str, set[str]] = {}
    for jail in _fail2ban_jails():
        proc = run(["fail2ban-client", "status", jail], timeout=15)
        ips: set[str] = set()
        for line in (proc.stdout or "").splitlines():
            if "Banned IP list:" in line:
                raw = line.split(":", 1)[1]
                for token in raw.split():
                    try:
                        ips.add(str(ipaddress.ip_address(token)))
                    except ValueError:
                        continue
        result[jail] = ips
    return result


def _fail2ban_apply_desired(
    desired: dict[str, dict[str, int]],
    current: dict[str, set[str]],
) -> list[str]:
    errors: list[str] = []
    jails = sorted(set(desired) | set(current))
    for jail in jails:
        if not clmod.JAIL_RE.fullmatch(jail):
            continue
        want = set((desired.get(jail) or {}).keys())
        have = set(current.get(jail) or set())
        for ip in sorted(have - want):
            proc = run(["fail2ban-client", "set", jail, "unbanip", ip], timeout=15)
            if proc.returncode != 0:
                errors.append(f"{jail} unban {ip}: {(proc.stderr or proc.stdout).strip()[:120]}")
        for ip in sorted(want - have):
            proc = run(["fail2ban-client", "set", jail, "banip", ip], timeout=15)
            if proc.returncode != 0:
                errors.append(f"{jail} ban {ip}: {(proc.stderr or proc.stdout).strip()[:120]}")
    return errors


def _cluster_fail2ban_local_prepare(runtime: dict, now: int) -> tuple[dict, dict, dict[str, set[str]]]:
    current = _fail2ban_active_bans()
    prev = clmod.normalize_ban_state(runtime.get("fail2ban"))
    local_bans: dict[str, dict[str, int]] = {}
    local_tomb: dict[str, dict[str, int]] = {}
    for jail, ips in current.items():
        for ip in ips:
            local_bans.setdefault(jail, {})[ip] = int(
                (prev["bans"].get(jail) or {}).get(ip) or now
            )
    for jail, entries in prev["bans"].items():
        for ip in entries:
            if ip not in current.get(jail, set()):
                local_tomb.setdefault(jail, {})[ip] = now
    for jail, entries in prev["tombstones"].items():
        for ip, ts in entries.items():
            if now - int(ts) <= clmod.BAN_TOMBSTONE_TTL:
                local_tomb.setdefault(jail, {})[ip] = max(
                    int(ts), local_tomb.get(jail, {}).get(ip, 0)
                )
    return local_bans, local_tomb, current


def _cluster_fail2ban_apply_merged(
    runtime: dict,
    merged: dict,
    current: dict[str, set[str]],
    now: int,
) -> list[str]:
    errors = _fail2ban_apply_desired(merged["bans"], current)
    _cluster_runtime_update(
        {
            "fail2ban": merged,
            "last_fail2ban_sync": {
                "at": now,
                "ok": not errors,
                "error": "; ".join(errors)[:400],
                "bans": sum(len(v) for v in merged["bans"].values()),
            },
        }
    )
    return errors


def _cluster_fail2ban_receive(envelope: dict) -> dict:
    state = _load_cluster_state()
    if not state.get("enabled") or not state.get("fail2ban_sync"):
        return {"ok": False, "error": "Fail2ban-Sync deaktiviert"}
    runtime = _load_cluster_runtime()
    now = int(time.time())
    local_bans, local_tomb, current = _cluster_fail2ban_local_prepare(runtime, now)
    remote = clmod.parse_bans_payload(
        {"bans": envelope.get("bans"), "tombstones": envelope.get("tombstones")}
    )
    merged = clmod.merge_ban_state(
        local_bans, local_tomb, remote["bans"], remote["tombstones"], now
    )
    errors = _cluster_fail2ban_apply_merged(runtime, merged, current, now)
    return {
        "ok": not errors,
        "error": "; ".join(errors)[:400],
        "node_id": state.get("node_id", ""),
        "bans": merged["bans"],
        "tombstones": merged["tombstones"],
    }


def cluster_fail2ban_sync(payload: str = "{}") -> dict:
    try:
        state = _load_cluster_state()
        if not state.get("enabled") or not state.get("fail2ban_sync"):
            return {"ok": True, "skipped": True, "reason": "Fail2ban-Sync deaktiviert"}
        if not shutil.which("fail2ban-client"):
            return {"ok": True, "skipped": True, "reason": "fail2ban-client fehlt"}
        runtime = _load_cluster_runtime()
        now = int(time.time())
        local_bans, local_tomb, current = _cluster_fail2ban_local_prepare(runtime, now)
        try:
            response = _cluster_ssh_envelope(
                state,
                {
                    "action": "fail2ban-sync",
                    "node_id": state["node_id"],
                    "bans": local_bans,
                    "tombstones": local_tomb,
                },
                timeout=30,
            )
            if not response.get("ok"):
                raise HelperError(str(response.get("error") or "Peer hat Fail2ban-Sync abgelehnt"))
            remote = clmod.parse_bans_payload(
                {"bans": response.get("bans"), "tombstones": response.get("tombstones")}
            )
            merged = clmod.merge_ban_state(
                local_bans, local_tomb, remote["bans"], remote["tombstones"], now
            )
            errors = _cluster_fail2ban_apply_merged(runtime, merged, current, now)
            if errors:
                raise HelperError("; ".join(errors))
            return {
                "ok": True,
                "bans": sum(len(v) for v in merged["bans"].values()),
                "node_id": response.get("node_id", ""),
            }
        except HelperError as exc:
            _cluster_runtime_update(
                {
                    "last_fail2ban_sync": {
                        "at": now,
                        "ok": False,
                        "error": str(exc)[:400],
                        "bans": sum(len(v) for v in local_bans.values()),
                    }
                }
            )
            _log_net(f"CLUSTER fail2ban-sync failed: {exc}")
            return {"ok": False, "error": str(exc)}
    except (HelperError, clmod.ClusterError, OSError) as exc:
        return {"ok": False, "error": str(exc)}


def cluster_switch(payload: str = "{}") -> dict:
    try:
        state = _load_cluster_state()
        if not state.get("enabled"):
            raise HelperError("Cluster deaktiviert")
        if not _cluster_local_master(state):
            raise HelperError("Node ist nicht Master")
        if state.get("lease_sync"):
            lease = _cluster_lease_sync("{}", force=True)
            if not lease.get("ok"):
                raise HelperError(
                    "Finaler Lease-Abgleich fehlgeschlagen: " + str(lease.get("error") or "")
                )
        try:
            peer_status = _cluster_ssh_envelope(state, {"action": "status"}, timeout=15)
        except HelperError as exc:
            raise HelperError("Peer nicht erreichbar: " + str(exc)) from exc
        peer_priorities = peer_status.get("vrrp_priorities") or {}
        released = _cluster_ssh_envelope(state, {"action": "manual-release"}, timeout=20)
        if not released.get("ok"):
            raise HelperError(str(released.get("error") or "Peer konnte nicht freigegeben werden"))
        flags_dir = Path("/run/scutarius")
        flags_dir.mkdir(parents=True, exist_ok=True)
        try:
            interfaces_state = _load_network_state()
        except HelperError:
            interfaces_state = None
        forced: list[str] = []
        for entry in (interfaces_state or {}).get("vrrp") or []:
            if not isinstance(entry, dict) or not entry.get("name"):
                continue
            name = str(entry["name"])
            local_priority = int(entry.get("priority") or 0)
            peer_priority = int(peer_priorities.get(name) or 0)
            # Only force ourselves down when we would otherwise preempt the
            # peer (or tie); a naturally lower-priority standby does not need
            # the -100 weight and keeps health-check failover working.
            if local_priority >= peer_priority:
                (flags_dir / f"vrrp-force-backup-{name}").write_text("1\n", encoding="utf-8")
                forced.append(name)
        return {"ok": True, "forced_backup": forced, "peer_released": True}
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}


def cluster_rolling_update() -> dict:
    try:
        state = _load_cluster_state()
        if not state.get("enabled"):
            raise HelperError("Cluster deaktiviert")
        if not _cluster_local_master(state):
            raise HelperError("Rollierendes Update nur auf dem Master starten")
        try:
            latest = updatermod.fetch_latest(timeout=20)
            if not updatermod.is_newer(latest, appconfig.PRODUCT_VERSION):
                raise HelperError(
                    f"Keine neuere Version verfuegbar (installiert {appconfig.PRODUCT_VERSION}, remote {latest})"
                )
        except updatermod.UpdateError as exc:
            raise HelperError(str(exc)) from exc
        try:
            peer = _cluster_ssh_envelope(state, {"action": "status"}, timeout=15)
        except HelperError as exc:
            raise HelperError("Peer nicht erreichbar: " + str(exc)) from exc
        if peer.get("master"):
            raise HelperError("Peer ist Master; bitte zuerst Master-Rolle pruefen")
        if peer.get("update_running"):
            raise HelperError("Auf dem Peer laeuft bereits ein Update")
        try:
            started = _cluster_ssh_envelope(state, {"action": "update-install"}, timeout=60)
        except HelperError as exc:
            raise HelperError("Peer-Update konnte nicht gestartet werden: " + str(exc)) from exc
        if not started.get("ok"):
            raise HelperError(
                "Peer-Update konnte nicht gestartet werden: "
                + str(started.get("error") or "unbekannter Fehler")
            )
        deadline = time.time() + 900
        peer_ready = False
        while time.time() < deadline:
            time.sleep(10)
            try:
                current = _cluster_ssh_envelope(state, {"action": "status"}, timeout=15)
            except HelperError:
                continue
            if current.get("update_state") == "failed":
                raise HelperError(
                    "Peer-Update fehlgeschlagen: " + str(current.get("update_error") or "")
                )
            if current.get("product_version") == latest and not current.get("update_running"):
                peer_ready = True
                break
        if not peer_ready:
            raise HelperError("Peer-Update nicht innerhalb von 15 Minuten abgeschlossen")
        switched = cluster_switch("{}")
        if not switched.get("ok"):
            raise HelperError("Master-Wechsel fehlgeschlagen: " + str(switched.get("error") or ""))
        wait_deadline = time.time() + 30
        while time.time() < wait_deadline and _cluster_local_master(state):
            time.sleep(1)
        if _cluster_local_master(state):
            raise HelperError("Master-Wechsel wurde nicht bestaetigt (VRRP/VIP pruefen)")
        result = update_install(latest)
        if not result.get("ok"):
            raise HelperError(
                "Update des alten Masters konnte nicht gestartet werden: "
                + str(result.get("error") or "")
            )
        _log_net(f"CLUSTER rolling update started target={latest}")
        return {
            "ok": True,
            "target_version": latest,
            "peer_updated": True,
            "master_switched": True,
            "local_update_started": True,
        }
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}


def _cluster_conntrackd_transition(master: bool) -> dict:
    """Commit/resync conntrackd caches on VRRP role transitions."""
    try:
        state = _load_cluster_state()
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    if not state.get("enabled") or not state.get("conntrackd"):
        return {"ok": True, "skipped": True}
    binary = shutil.which("conntrackd")
    if not binary or service_state(CONNTRACKD_SERVICE) != "active":
        return {"ok": True, "skipped": True}
    # Same sequence as the conntrackd primary-backup example:
    # master commits the synced external cache, flushes caches, resyncs from
    # the kernel table and pushes a bulk update; backup shortens kernel
    # timeouts and requests a resync from the new master.
    argv = (
        [["-c"], ["-f"], ["-R"], ["-B"]]
        if master
        else [["-t"], ["-n"]]
    )
    errors: list[str] = []
    for args in argv:
        proc = run([binary, *args], timeout=20)
        if proc.returncode != 0:
            detail = (proc.stderr.strip() or proc.stdout.strip())[:200]
            errors.append(f"conntrackd {' '.join(args)}: {detail or proc.returncode}")
    if errors:
        _log_net("CLUSTER conntrackd transition failed: " + "; ".join(errors))
    return {"ok": not errors, "master": master, "errors": errors}


def cluster_vrrp_notify() -> dict:
    try:
        state = _load_cluster_state()
        if not state.get("enabled"):
            return {"ok": True, "skipped": True}
        force_backup = os.environ.get("SCUTARIUS_CLUSTER_FORCE_BACKUP") == "1"
        if force_backup:
            master = False
        else:
            try:
                master = _cluster_local_master(state)
            except HelperError:
                master = False
        if master:
            for flag in Path("/run/scutarius").glob("vrrp-force-backup-*"):
                flag.unlink(missing_ok=True)
        result = _cluster_services_sync(master=master)
        transition = _cluster_conntrackd_transition(master)
        if isinstance(result, dict):
            result["conntrackd_transition"] = transition
        return result
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}


def cluster_receive(raw: str) -> dict:
    try:
        try:
            envelope = json.loads(raw or "{}")
        except ValueError as exc:
            raise HelperError("Cluster-Envelope ist kein gueltiges JSON") from exc
        if not isinstance(envelope, dict):
            raise HelperError("Cluster-Envelope ist korrupt")
        action = str(envelope.get("action") or "")
        if action == "status":
            state = _load_cluster_state()
            return _cluster_local_summary(state)
        if action == "config-sync":
            state = _load_cluster_state()
            if not state.get("enabled"):
                raise HelperError("Cluster deaktiviert")
            try:
                archive = base64.b64decode(str(envelope.get("archive") or ""), validate=True)
            except Exception as exc:  # noqa: BLE001
                raise HelperError("Archiv-Base64 ungueltig") from exc
            result = _cluster_apply_archive(archive, local_state=state, source="peer")
            result["receiver_node_id"] = str(state.get("node_id") or "")
            _cluster_runtime_update(
                {
                    "last_sync_received": {
                        "at": int(time.time()),
                        "hash": result["config_hash"],
                        "node_id": result.get("node_id", ""),
                        "ok": True,
                        "error": "",
                        "source": "peer",
                    }
                }
            )
            return result
        if action == "lease-sync":
            return _cluster_lease_receive(envelope)
        if action == "fail2ban-sync":
            return _cluster_fail2ban_receive(envelope)
        if action == "manual-release":
            for flag in Path("/run/scutarius").glob("vrrp-force-backup-*"):
                flag.unlink(missing_ok=True)
            return {"ok": True}
        if action == "update-install":
            state = _load_cluster_state()
            if not state.get("enabled"):
                raise HelperError("Cluster deaktiviert")
            if _cluster_local_master(state):
                raise HelperError("Update nur auf dem Standby erlaubt")
            return update_install("")
        raise HelperError(f"Unbekannte Cluster-Aktion: {action!r}")
    except (HelperError, clmod.ClusterError, OSError) as exc:
        return {"ok": False, "error": str(exc)}


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------
def main(argv: list[str]) -> int:
    if not argv:
        print(json.dumps({"ok": False, "error": "keine Aktion"}))
        return 2
    action, args = argv[0], argv[1:]

    try:
        if action == "ping":
            result = {"ok": True}
        elif action == "status":
            result = status()
        elif action == "cluster-status":
            result = cluster_status()
        elif action == "cluster-role":
            result = cluster_role()
        elif action == "cluster-apply":
            result = cluster_apply(sys.stdin.read() if not sys.stdin.isatty() else "{}")
        elif action == "cluster-scan-hostkey":
            result = cluster_scan_hostkey(sys.stdin.read() if not sys.stdin.isatty() else "{}")
        elif action == "cluster-sync":
            result = cluster_sync(sys.stdin.read() if not sys.stdin.isatty() else "{}")
        elif action == "cluster-receive":
            result = cluster_receive(sys.stdin.read() if not sys.stdin.isatty() else "")
        elif action == "cluster-lease-sync":
            result = cluster_lease_sync(sys.stdin.read() if not sys.stdin.isatty() else "{}")
        elif action == "cluster-fail2ban-sync":
            result = cluster_fail2ban_sync()
        elif action == "cluster-switch":
            result = cluster_switch(sys.stdin.read() if not sys.stdin.isatty() else "{}")
        elif action == "cluster-rolling-update":
            result = cluster_rolling_update()
        elif action == "cluster-rollback":
            result = cluster_rollback(sys.stdin.read() if not sys.stdin.isatty() else "{}")
        elif action == "cluster-vrrp-notify":
            result = cluster_vrrp_notify()
        elif action == "nft-ruleset":
            result = nft_ruleset()
        elif action == "firewall-apply":
            result = apply_firewall()
        elif action == "wg-apply":
            result = apply_wireguard()
        elif action == "wg-show":
            result = wg_show(args[0] if args else "wg0")
        elif action == "vpn-log-collect":
            result = vpn_log_collect()
        elif action == "wg-interface-keys":
            result = wg_interface_keys(args[0] if args else "wg0")
        elif action == "ipsec-status":
            result = ipsec_status()
        elif action == "ipsec-active":
            result = ipsec_active()
        elif action == "ipsec-psk-apply":
            result = apply_psk()
        elif action == "ipsec-reload":
            result = ipsec_reload()
        elif action == "ocserv-status":
            result = ocserv_status()
        elif action == "ocserv-apply":
            result = ocserv_apply()
        elif action == "ocserv-ldap-test":
            result = ocserv_ldap_test()
        elif action == "ocserv-radius-test":
            result = ocserv_radius_test()
        elif action == "ocserv-user-set":
            username = args[0] if args else ""
            group_id = args[1] if len(args) > 1 else "default"
            password = sys.stdin.read() if not sys.stdin.isatty() else ""
            if password.endswith("\n"):
                password = password[:-1]
            result = ocserv_user_set(username, password, group_id)
        elif action == "ocserv-user-set-hash":
            username = args[0] if args else ""
            group_id = args[1] if len(args) > 1 else "default"
            hash_type = args[2] if len(args) > 2 else ""
            binding_username = args[3] if len(args) > 3 else ""
            hash_value = sys.stdin.read() if not sys.stdin.isatty() else ""
            if hash_value.endswith("\n"):
                hash_value = hash_value[:-1]
            result = ocserv_user_set_hash(
                username, hash_value, hash_type, group_id, binding_username
            )
        elif action == "ocserv-user-rename":
            result = ocserv_user_rename(
                args[0] if args else "", args[1] if len(args) > 1 else ""
            )
        elif action == "ocserv-user-delete":
            result = ocserv_user_delete(args[0] if args else "")
        elif action == "ocserv-disconnect":
            result = ocserv_disconnect(
                args[0] if len(args) > 0 else "",
                args[1] if len(args) > 1 else "",
            )
        elif action == "vpn-auth-unban":
            result = vpn_auth_unban(args[0] if args else "")
        elif action == "dashboard-data":
            result = dashboard_data()
        elif action == "ntp-status":
            result = ntp_status()
        elif action == "ntp-apply":
            result = ntp_apply()
        elif action == "ssh-status":
            result = ssh_status()
        elif action == "ssh-apply":
            result = ssh_apply()
        elif action == "routing-apply":
            result = routing_apply()
        elif action == "routing-status":
            result = routing_status()
        elif action == "qos-apply":
            result = qos_apply()
        elif action == "qos-runtime":
            result = qos_runtime()
        elif action == "cert-list":
            result = cert_list()
        elif action == "cert-generate":
            result = cert_generate(sys.stdin.read() if not sys.stdin.isatty() else "")
        elif action == "cert-import":
            result = cert_import(sys.stdin.read() if not sys.stdin.isatty() else "")
        elif action == "cert-delete":
            result = cert_delete(args[0] if args else "")
        elif action == "system-power":
            result = system_power(args[0] if args else "")
        elif action == "interfaces-status":
            result = interfaces_status()
        elif action == "resolver-apply":
            result = resolver_apply()
        elif action == "dhcp-leases":
            result = dhcp_leases()
        elif action == "installer-plan":
            result = installer_plan(sys.stdin.read())
        elif action == "installer-apply":
            result = installer_apply(sys.stdin.read())
        elif action == "interfaces-plan":
            result = interfaces_plan()
        elif action == "interfaces-adopt":
            result = interfaces_adopt()
        elif action == "interfaces-apply":
            result = interfaces_apply()
        elif action == "interfaces-apply-initial":
            result = interfaces_apply_initial()
        elif action == "interfaces-l2-regenerate":
            result = interfaces_l2_regenerate()
        elif action == "interfaces-confirm":
            result = interfaces_confirm(args[0] if args else "")
        elif action == "interfaces-rollback":
            result = interfaces_rollback()
        elif action == "interfaces-rollback-timer":
            result = interfaces_rollback_timer(args[0] if args else "")
        elif action == "suricata-alerts":
            result = suricata_alerts(int(args[0]) if args else 100)
        elif action == "suricata-eve":
            result = suricata_eve(
                int(args[0]) if args else 300,
                args[1] if len(args) > 1 else "",
            )
        elif action == "suricata-categories":
            result = suricata_categories()
        elif action == "suricata-update":
            result = suricata_update()
        elif action == "suricata-apply":
            result = suricata_apply(args[0] if args else "")
        elif action == "suricata-base-search":
            result = suricata_base_search(
                args[0] if args else "", args[1] if len(args) > 1 else "50"
            )
        elif action == "suricata-base-lookup":
            result = suricata_base_lookup()
        elif action == "terminal-run":
            result = terminal_run(sys.stdin.read())
        elif action == "scan-run":
            result = scan_run(sys.stdin.read())
        elif action == "capture-run":
            result = capture_run(sys.stdin.read())
        elif action == "torch-data":
            result = torch_data(
                args[0] if len(args) > 0 else "",
                args[1] if len(args) > 1 else "",
                args[2] if len(args) > 2 else "",
                args[3] if len(args) > 3 else "",
                int(args[4]) if len(args) > 4 and str(args[4]).strip().isdigit() else 100,
            )
        elif action == "scripts-apply":
            result = scripts_apply()
        elif action == "script-run":
            result = script_run(
                args[0] if args else "", args[1] if len(args) > 1 else "manual"
            )
        elif action == "scripts-runtime":
            result = scripts_runtime()
        elif action == "netwatch-apply":
            result = netwatch_apply()
        elif action == "netwatch-status":
            result = netwatch_status()
        elif action == "netwatch-run":
            result = netwatch_run(False)
        elif action == "netwatch-check":
            result = netwatch_run(True)
        elif action == "dns-filter-apply":
            result = dns_filter_apply()
        elif action == "dns-filter-fetch":
            result = dns_filter_fetch(sys.stdin.read())
        elif action == "dns-filter-update-start":
            result = dns_filter_update_start()
        elif action == "dns-filter-update-status":
            result = dns_filter_update_status()
        elif action == "dns-filter-update-run":
            result = dns_filter_update_run(args[0] if args else "")
        elif action == "dns-filter-status":
            result = dns_filter_status()
        elif action == "blocklist-update":
            result = blocklist_update()
        elif action == "geoip-update":
            _geo_mode = ""
            if not sys.stdin.isatty():
                try:
                    _geo_mode = sys.stdin.read().strip()
                except OSError:
                    _geo_mode = ""
            result = geoip_update(_geo_mode or "all")
        elif action == "monitoring-apply":
            result = monitoring_apply(sys.stdin.read())
        elif action == "monitoring-status":
            result = monitoring_status()
        elif action == "webhook-test":
            result = webhook_test()
        elif action == "config-backup-create":
            result = config_backup_create(sys.stdin.read())
        elif action == "config-backup-list":
            result = config_backup_list()
        elif action == "config-backup-status":
            result = config_backup_status()
        elif action == "config-backup-apply":
            result = config_backup_apply(sys.stdin.read())
        elif action == "config-backup-run":
            result = config_backup_run()
        elif action == "config-backup-read":
            result = config_backup_read(args[0] if args else "")
        elif action == "config-backup-delete":
            result = config_backup_delete(args[0] if args else "")
        elif action == "config-backup-prune":
            result = config_backup_prune(sys.stdin.read())
        elif action == "config-backup-inspect":
            result = config_backup_inspect(sys.stdin.read())
        elif action == "config-backup-restore":
            result = config_backup_restore(sys.stdin.read())
        elif action == "multiwan-apply":
            result = multiwan_apply()
        elif action == "multiwan-run":
            result = multiwan_run(False)
        elif action == "multiwan-check":
            result = multiwan_run(True)
        elif action == "multiwan-status":
            result = multiwan_status()
        elif action == "pki-status":
            result = pki_status()
        elif action == "pki-ca-create":
            result = pki_ca_create(sys.stdin.read())
        elif action == "pki-issue":
            result = pki_issue(sys.stdin.read())
        elif action == "pki-revoke":
            result = pki_revoke(sys.stdin.read())
        elif action == "pki-read":
            result = pki_read(sys.stdin.read())
        elif action == "pki-assign":
            result = pki_assign(sys.stdin.read())
        elif action == "ipsec-s2s-apply":
            result = ipsec_s2s_apply()
        elif action == "acme-apply":
            result = acme_apply()
        elif action == "acme-status":
            result = acme_status()
        elif action == "acme-issue":
            result = acme_issue()
        elif action == "acme-renew":
            result = acme_renew(sys.stdin.read())
        elif action == "acme-deploy":
            result = acme_deploy()
        elif action == "pbr-apply":
            result = pbr_apply()
        elif action == "pbr-status":
            result = pbr_status()
        elif action == "ddns-apply":
            result = ddns_apply()
        elif action == "ddns-run":
            result = ddns_run(sys.stdin.read())
        elif action == "ddns-status":
            result = ddns_status()
        elif action == "kernel-routes-apply":
            result = kernel_routes_apply()
        elif action == "kernel-routes-run":
            result = kernel_routes_run()
        elif action == "kernel-routes-status":
            result = kernel_routes_status()
        elif action == "service":
            result = service(args[0], args[1])
        elif action == "logs":
            result = logs(
                args[0],
                int(args[1]) if len(args) > 1 else 200,
                args[2] if len(args) > 2 else "",
                args[3] if len(args) > 3 else "unit",
            )
        elif action == "block-log":
            result = block_log(int(args[0]) if args else 1000)
        elif action == "gui-restart":
            result = gui_restart()
        elif action == "update-check":
            result = update_check()
        elif action == "update-status":
            result = update_status()
        elif action == "update-install":
            result = update_install(args[0] if args else "")
        elif action == "update-run":
            result = update_run(args[0] if args else "")
        elif action == "os-update-status":
            result = os_update_status()
        elif action == "os-update-check":
            result = os_update_check()
        elif action == "os-update-install":
            result = os_update_install()
        elif action == "os-update-run":
            result = os_update_run(args[0] if args else "")
        elif action == "openvpn-status":
            result = openvpn_status()
        elif action == "openvpn-apply":
            result = openvpn_apply()
        elif action == "openvpn-firewall":
            result = openvpn_firewall_apply()
        elif action == "openvpn-user-set":
            result = openvpn_user_set(sys.stdin.read() if not sys.stdin.isatty() else "")
        elif action == "openvpn-user-delete":
            result = openvpn_user_delete(args[0] if args else "")
        elif action == "openvpn-user-config":
            result = openvpn_user_config(sys.stdin.read() if not sys.stdin.isatty() else "")
        elif action == "openvpn-peer-set":
            result = openvpn_s2s_peer_set(sys.stdin.read() if not sys.stdin.isatty() else "")
        elif action == "openvpn-peer-delete":
            result = openvpn_s2s_peer_delete(args[0] if args else "")
        elif action == "openvpn-peer-config":
            result = openvpn_peer_config(args[0] if args else "")
        elif action == "openvpn-client-set":
            result = openvpn_s2s_client_set(sys.stdin.read() if not sys.stdin.isatty() else "")
        elif action == "openvpn-client-delete":
            result = openvpn_s2s_client_delete(args[0] if args else "")
        elif action == "openvpn-disconnect":
            result = openvpn_disconnect(args[0] if args else "")
        elif action == "openvpn-user-totp":
            result = openvpn_user_totp(args[0] if args else "")
        else:
            raise HelperError(f"unbekannte Aktion: {action}")
    except (HelperError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1
    except subprocess.TimeoutExpired:
        print(json.dumps({"ok": False, "error": "Zeitueberschreitung"}))
        return 1
    except Exception as exc:  # noqa: BLE001 - never leak a traceback to the web app
        print(json.dumps({"ok": False, "error": f"interner Fehler: {exc}"}))
        return 1

    if isinstance(result, str):
        print(result)
    else:
        print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
