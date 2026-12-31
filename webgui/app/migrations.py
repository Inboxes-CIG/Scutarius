"""Schema/state migrations for scutarius.

Runs idempotently at application start (and can be run from provisioning).
Every migration step creates a backup of the state files it touches.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
from pathlib import Path

CURRENT_SCHEMA = 29
SCHEMA_FILE = "schema.json"


def _state_dir() -> Path:
    return Path(os.environ.get("SCUTARIUS_STATE_DIR", "/etc/scutarius"))


def _read_json(path: Path, default):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def _write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".mig-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _backup(state: Path) -> Path:
    backup = state / "migration-backups" / f"schema-before-{CURRENT_SCHEMA}-{time.strftime('%Y%m%d-%H%M%S')}"
    backup.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in (
        "users.json",
        "ntp.json",
        "interfaces.json",
        "routing.json",
        "qos.json",
        "openconnect.json",
        "openconnect-groups.json",
        "openconnect-ldap.json",
        "openconnect-radius.json",
        "openconnect-totp.json",
        "suricata.json",
        "blocklists.json",
        "scripts.json",
        "netwatch.json",
        "dns-filter.json",
        "monitoring.json",
        "multiwan.json",
        "pki.json",
        "ipsec.json",
        "wireguard.json",
        "ipsec-profiles.json",
        "acme.json",
        "pbr.json",
        "ddns.json",
        "kernel-routes.json",
        "schema.json",
    ):
        src = state / name
        if src.exists():
            shutil.copy2(src, backup / name)
    return backup


def _migrate_v1(state: Path) -> None:
    # GUI roles for existing admin accounts; ntp.json default state.
    users_path = state / "users.json"
    users = _read_json(users_path, {})
    if isinstance(users, dict) and users:
        changed = False
        for username, record in users.items():
            if isinstance(record, dict):
                if record.get("role") not in ("admin", "operator", "readonly"):
                    record["role"] = "admin"
                    changed = True
                if "created" not in record:
                    record["created"] = int(time.time())
                    changed = True
        if changed:
            _write_json(users_path, users)

    ntp_path = state / "ntp.json"
    if not ntp_path.exists():
        import systemconf  # local module

        _write_json(ntp_path, systemconf.default_ntp())


def _migrate_v2(state: Path) -> None:
    """Phase 2: interfaces state v3 + VRRP list, keep all existing settings."""
    path = state / "interfaces.json"
    data = _read_json(path, None)
    if not isinstance(data, dict):
        return
    changed = False
    try:
        current_version = int(data.get("version", 0) or 0)
    except (TypeError, ValueError):
        current_version = 0
    if current_version < 3:
        data["version"] = 3
        changed = True
    if not isinstance(data.get("vrrp"), list):
        data["vrrp"] = []
        changed = True
    for item in data.get("interfaces") or []:
        if not isinstance(item, dict):
            continue
        if item.get("kind") == "bridge":
            if "stp_mode" not in item:
                item["stp_mode"] = "stp" if item.get("stp") else "none"
                changed = True
            members = [str(m) for m in (item.get("members") or []) if isinstance(m, str)]
            defaults = {
                "stp": item.get("stp_mode") != "none",
                "stp_priority": 32768,
                "vlan_filtering": False,
                "pvid": 1,
                "ethertype": "8100",
                "port_vlans": {
                    member: {"pvid": 1, "tagged": [], "untagged": []} for member in members
                },
            }
            for key, value in defaults.items():
                if key not in item:
                    item[key] = value
                    changed = True
        elif item.get("kind") == "bond":
            defaults = {
                "mode": "active-backup",
                "monitor": "mii",
                "mii_interval": 100,
                "arp_interval": 0,
                "arp_targets": [],
                "arp_validate": "none",
                "transmit_hash_policy": "layer2",
                "min_links": 0,
                "lacp_rate": "slow",
                "lacp_active": True,
                "lacp_user_key": 0,
                "ad_select": "stable",
            }
            for key, value in defaults.items():
                if key not in item:
                    item[key] = value
                    changed = True
    if changed:
        _write_json(path, data)


def _migrate_v3(state: Path) -> None:
    """Static DHCP leases and static DNS entries, interfaces state v4."""
    path = state / "interfaces.json"
    data = _read_json(path, None)
    if not isinstance(data, dict):
        return
    changed = False
    try:
        current_version = int(data.get("version", 0) or 0)
    except (TypeError, ValueError):
        current_version = 0
    if current_version < 4:
        data["version"] = 4
        changed = True
    for key in ("dhcp_static", "dns_static"):
        if not isinstance(data.get(key), list):
            data[key] = []
            changed = True
    if changed:
        _write_json(path, data)


def _migrate_v4(state: Path) -> None:
    """Routing (FRR) and QoS (tc) default state files."""
    import qos  # local module
    import routing  # local module

    for name, default in (
        ("routing.json", routing.default_routing()),
        ("qos.json", qos.default_qos()),
    ):
        path = state / name
        if not path.exists():
            _write_json(path, default)


def _migrate_v5(state: Path) -> None:
    """OpenConnect Phase 5: RADIUS/TOTP defaults + group auth profile fields."""
    import openconnect  # local module

    for name, default in (
        ("openconnect-radius.json", openconnect.default_radius_settings()),
        ("openconnect-totp.json", openconnect.default_totp_state()),
    ):
        path = state / name
        if not path.exists():
            _write_json(path, default)
    groups_path = state / "openconnect-groups.json"
    raw_groups = _read_json(groups_path, None)
    if isinstance(raw_groups, dict):
        try:
            normalized = openconnect.normalize_groups_state(raw_groups)
        except openconnect.OpenConnectError:
            pass
        else:
            _write_json(groups_path, normalized)


def _migrate_v6(state: Path) -> None:
    """Suricata Phase 6: IDS/IPS mode + custom rules state defaults."""
    import suricata  # local module

    path = state / "suricata.json"
    if not path.exists():
        _write_json(path, suricata.default_state())


def _migrate_v7(state: Path) -> None:
    """Suricata SID disable management: state v2 with disabled_sids."""
    import suricata  # local module

    path = state / "suricata.json"
    raw = _read_json(path, None)
    if not isinstance(raw, dict):
        _write_json(path, suricata.default_state())
        return
    try:
        normalized = suricata.normalize_state(raw)
    except suricata.SuricataError:
        return
    _write_json(path, normalized)


def _migrate_v8(state: Path) -> None:
    """Phase 7: managed scripts/cron + Netwatch state defaults."""
    import automation  # local module

    for name, default in (
        ("scripts.json", automation.default_scripts_state()),
        ("netwatch.json", automation.default_netwatch_state()),
    ):
        path = state / name
        if not path.exists():
            _write_json(path, default)


def _migrate_v9(state: Path) -> None:
    """Phase 8: DNS filter state defaults."""
    import dnsfilter  # local module

    path = state / "dns-filter.json"
    if not path.exists():
        _write_json(path, dnsfilter.default_state())


def _migrate_v10(state: Path) -> None:
    """Phase 9: monitoring/notification state defaults."""
    import monitoring  # local module

    path = state / "monitoring.json"
    if not path.exists():
        _write_json(path, monitoring.default_state())


def _migrate_v11(state: Path) -> None:
    """Phase 10: configuration backups directory (no new state file)."""
    backup_dir = state / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)


def _migrate_v12(state: Path) -> None:
    """Phase 11: Multi-WAN state defaults."""
    import multiwan  # local module

    path = state / "multiwan.json"
    if not path.exists():
        _write_json(path, multiwan.default_state())


def _migrate_v13(state: Path) -> None:
    """Phase 12: interfaces state v5 with ipv6_server defaults."""
    path = state / "interfaces.json"
    raw = _read_json(path, None)
    if not isinstance(raw, dict):
        return
    changed = False
    try:
        current_version = int(raw.get("version", 0) or 0)
    except (TypeError, ValueError):
        current_version = 0
    if current_version < 5:
        raw["version"] = 5
        changed = True
    default_server = {
        "enabled": False,
        "mode": "slaac",
        "dns_servers": [],
        "lease_time_s": 3600,
        "ra_interval_s": 30,
        "router_lifetime_s": 1800,
        "pool_start": "",
        "pool_end": "",
        "ndp_proxy": False,
        "ndp_upstream": "",
    }
    for item in raw.get("interfaces") or []:
        if isinstance(item, dict) and "ipv6_server" not in item:
            item["ipv6_server"] = dict(default_server)
            changed = True
    if changed:
        _write_json(path, raw)


def _migrate_v14(state: Path) -> None:
    """Phase 13: PKI state defaults + IPsec state v2 (connections)."""
    import pki as pkimod  # local module
    import s2s as s2smod  # local module

    pki_path = state / "pki.json"
    if not pki_path.exists():
        _write_json(pki_path, pkimod.default_state())
    ipsec_path = state / "ipsec.json"
    raw_ipsec = _read_json(ipsec_path, None)
    if isinstance(raw_ipsec, dict):
        try:
            normalized = s2smod.normalize_state(raw_ipsec)
        except s2smod.S2sError:
            pass
        else:
            _write_json(ipsec_path, normalized)


def _migrate_v15(state: Path) -> None:
    """Phase 14: Let's Encrypt (ACME) state defaults."""
    import acme as acmemod  # local module

    path = state / "acme.json"
    if not path.exists():
        _write_json(path, acmemod.default_state())


def _migrate_v16(state: Path) -> None:
    """Phase 15: Policy-based routing state defaults."""
    import pbr as pbrmod  # local module

    path = state / "pbr.json"
    if not path.exists():
        _write_json(path, pbrmod.default_state())


def _migrate_v17(state: Path) -> None:
    """Phase 17: IPsec proposals/profiles state defaults."""
    import ipsecprofiles as ipsecprofmod  # local module

    path = state / ipsecprofmod.STATE_FILE
    if not path.exists():
        _write_json(path, ipsecprofmod.default_state())


def _migrate_v18(state: Path) -> None:
    """Phase 18: Dynamic DNS state defaults."""
    import ddns as ddnsmod  # local module

    path = state / ddnsmod.STATE_FILE
    if not path.exists():
        _write_json(path, ddnsmod.default_state())


def _migrate_v19(state: Path) -> None:
    """Phase 19: seed IPsec preset proposals/profiles when state is empty."""
    import ipsecprofiles as ipsecprofmod  # local module

    path = state / ipsecprofmod.STATE_FILE
    raw = _read_json(path, None) if path.exists() else None
    if raw is None:
        _write_json(path, ipsecprofmod.default_state())
        return
    if not isinstance(raw, dict):
        return
    if not (raw.get("proposals") or []) and not (raw.get("profiles") or []):
        _write_json(path, ipsecprofmod.default_state())


def _migrate_v20(state: Path) -> None:
    """Phase 20: kernel static routes state defaults."""
    import kernelroutes as kernmod  # local module

    path = state / kernmod.STATE_FILE
    if not path.exists():
        _write_json(path, kernmod.default_state())


def _migrate_v21(state: Path) -> None:
    """Phase 21: upgrade WireGuard state to v2 (interfaces + split fields)."""
    import wireguard as wgmod  # local module

    path = state / "wireguard.json"
    raw = _read_json(path, None)
    if raw is None:
        raw = {"peers": []}
    cfg_raw = _read_json(state / "config.json", {})
    cfg_raw = cfg_raw if isinstance(cfg_raw, dict) else {}
    cfg = {
        "wg_net": cfg_raw.get("wg_net", "10.10.0.0/24"),
        "wg_port": cfg_raw.get("wg_port", 51820),
        "wg_endpoint": cfg_raw.get("wg_endpoint", "192.168.56.10"),
        "lan_net": cfg_raw.get("lan_net", "192.168.56.0/24"),
    }
    try:
        normalized = wgmod.normalize_state(raw, cfg)
    except wgmod.WireGuardError:
        return
    if normalized != raw:
        _write_json(path, normalized)


def _migrate_v22(state: Path) -> None:
    """Phase 40: IP blocklists state and Suricata drop categories."""
    import blocklists as blmod

    path = state / blmod.STATE_FILE
    if not path.exists():
        _write_json(path, blmod.default_state())
    sur_path = state / "suricata.json"
    raw = _read_json(sur_path, None)
    if not isinstance(raw, dict):
        return
    changed = False
    if "drop_categories" not in raw:
        raw["drop_categories"] = []
        changed = True
    try:
        version = int(raw.get("version", 0))
    except (TypeError, ValueError):
        version = 0
    if version < 3:
        raw["version"] = 3
        changed = True
    if changed:
        _write_json(sur_path, raw)


def _migrate_v23(state: Path) -> None:
    """Phase 41: seed common blocklists (disabled) when none are configured."""
    import blocklists as blmod

    path = state / blmod.STATE_FILE
    raw = _read_json(path, None)
    if raw is None:
        _write_json(path, blmod.default_state())
        return
    if not isinstance(raw, dict):
        return
    lists = raw.get("lists")
    if not isinstance(lists, list) or not lists:
        _write_json(path, blmod.default_state())


def _migrate_v24(state: Path) -> None:
    """Phase 43: Geo-IP filter state defaults."""
    import geoip as geomod

    path = state / geomod.STATE_FILE
    if not path.exists():
        _write_json(path, geomod.default_state())


def _migrate_v25(state: Path) -> None:
    """Phase 44: seed editable baseline default filter rules."""
    import rules as rulemod

    cfg = _read_json(state / "config.json", {})
    net = _read_json(state / "interfaces.json", {})
    wan_ifaces: list[str] = []
    if isinstance(net, dict):
        for item in net.get("interfaces") or []:
            if isinstance(item, dict) and item.get("zone") == "wan" and item.get("name"):
                name = str(item["name"])
                if name not in wan_ifaces:
                    wan_ifaces.append(name)
    if not wan_ifaces and isinstance(cfg, dict) and cfg.get("wan_if"):
        wan_ifaces = [str(cfg["wan_if"])]
    path = state / "filter-rules.json"
    existing = _read_json(path, [])
    merged, added = rulemod.merge_default_filter_rules(existing, wan_ifaces)
    if added or not path.exists():
        _write_json(path, merged)


def _migrate_v26(state: Path) -> None:
    """Phase 62: refresh built-in default rule descriptions (own wording)."""
    import rules as rulemod

    path = state / "filter-rules.json"
    existing = _read_json(path, None)
    if not isinstance(existing, list):
        return
    updated, changed = rulemod.refresh_default_rule_descriptions(existing)
    if changed:
        _write_json(path, updated)


def _migrate_v27(state: Path) -> None:
    """Phase 64: split firewall filter rules into explicit IPv4/IPv6 families."""
    import rules as rulemod

    path = state / "filter-rules.json"
    existing = _read_json(path, None)
    if not isinstance(existing, list):
        return
    lists_raw = _read_json(state / "address-lists.json", {"lists": []})
    addresses = []
    if isinstance(lists_raw, dict):
        addresses = lists_raw.get("lists") or []
    elif isinstance(lists_raw, list):
        addresses = lists_raw
    try:
        list_index = rulemod.address_lists_index(addresses)
    except rulemod.RuleError:
        list_index = {}
    updated, changed = rulemod.split_filter_rules_to_families(existing, list_index)
    if changed:
        _write_json(path, updated)


def _migrate_v28(state: Path) -> None:
    """Phase 88: remove legacy default accept-untracked input/forward rules."""
    import rules as rulemod

    path = state / "filter-rules.json"
    existing = _read_json(path, None)
    if not isinstance(existing, list):
        return
    updated, removed = rulemod.remove_legacy_untracked_default_rules(existing)
    if removed:
        _write_json(path, updated)


def _migrate_v29(state: Path) -> None:
    """Phase 92: zone-based WAN default rules and remove default HIP rules."""
    import rules as rulemod

    path = state / "filter-rules.json"
    existing = _read_json(path, None)
    if not isinstance(existing, list):
        return
    updated, changed = rulemod.migrate_default_filter_rules_v29(existing)
    if changed:
        _write_json(path, updated)


def ensure_current(state_dir: Path | None = None) -> int:
    state = state_dir or _state_dir()
    state.mkdir(parents=True, exist_ok=True)
    schema = _read_json(state / SCHEMA_FILE, {})
    version = int(schema.get("version", 0)) if isinstance(schema, dict) else 0
    if version >= CURRENT_SCHEMA:
        return version
    _backup(state)
    if version < 1:
        _migrate_v1(state)
    if version < 2:
        _migrate_v2(state)
    if version < 3:
        _migrate_v3(state)
    if version < 4:
        _migrate_v4(state)
    if version < 5:
        _migrate_v5(state)
    if version < 6:
        _migrate_v6(state)
    if version < 7:
        _migrate_v7(state)
    if version < 8:
        _migrate_v8(state)
    if version < 9:
        _migrate_v9(state)
    if version < 10:
        _migrate_v10(state)
    if version < 11:
        _migrate_v11(state)
    if version < 12:
        _migrate_v12(state)
    if version < 13:
        _migrate_v13(state)
    if version < 14:
        _migrate_v14(state)
    if version < 15:
        _migrate_v15(state)
    if version < 16:
        _migrate_v16(state)
    if version < 17:
        _migrate_v17(state)
    if version < 18:
        _migrate_v18(state)
    if version < 19:
        _migrate_v19(state)
    if version < 20:
        _migrate_v20(state)
    if version < 21:
        _migrate_v21(state)
    if version < 22:
        _migrate_v22(state)
    if version < 23:
        _migrate_v23(state)
    if version < 24:
        _migrate_v24(state)
    if version < 25:
        _migrate_v25(state)
    if version < 26:
        _migrate_v26(state)
    if version < 27:
        _migrate_v27(state)
    if version < 28:
        _migrate_v28(state)
    if version < 29:
        _migrate_v29(state)
    _write_json(
        state / SCHEMA_FILE,
        {"version": CURRENT_SCHEMA, "migrated_at": int(time.time())},
    )
    return CURRENT_SCHEMA


if __name__ == "__main__":
    print(f"schema version {ensure_current()}")
